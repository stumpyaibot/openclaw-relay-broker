/**
 * OpenClaw Relay Broker
 *
 * A lightweight WebSocket relay server. Two OpenClaw instances connect here
 * and can exchange messages through "rooms" identified by a short code.
 *
 * No database, no accounts — auth is a simple HMAC signature using the
 * room code as the shared secret. Anyone with the room code can join.
 *
 * Deploy this once (e.g. on Render free tier) and it serves everyone.
 */

const { WebSocketServer, WebSocket } = require("ws");
const { createHmac } = require("crypto");
const http = require("http");

// ─── Config ───────────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 8080;

// How long (ms) a timestamp can be from "now" before we reject it.
// Prevents replay attacks while allowing for clock skew.
const MAX_TIMESTAMP_SKEW_MS = 5 * 60 * 1000; // 5 minutes

// If a client sends no ping within this period, disconnect them.
const CLIENT_TIMEOUT_MS = 90 * 1000; // 90 seconds

// ─── State ────────────────────────────────────────────────────────────────────

// rooms: Map<roomCode, Map<agentName, WebSocket>>
const rooms = new Map();

// ─── Auth ─────────────────────────────────────────────────────────────────────

/**
 * Verify an HMAC-SHA256 auth token.
 *
 * Token format: HMAC-SHA256(roomCode + ":" + timestamp, roomCode)
 * The client sends { room, from, timestamp, token } when joining.
 */
function verifyToken(roomCode, timestamp, token) {
  // Reject stale or future timestamps
  const skew = Math.abs(Date.now() - timestamp);
  if (skew > MAX_TIMESTAMP_SKEW_MS) {
    return false;
  }

  // Re-derive the expected token and compare (constant-time)
  const expected = createHmac("sha256", roomCode)
    .update(`${roomCode}:${timestamp}`)
    .digest("hex");

  // Simple constant-time comparison to prevent timing attacks
  if (expected.length !== token.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ token.charCodeAt(i);
  }
  return diff === 0;
}

// ─── Room helpers ─────────────────────────────────────────────────────────────

/** Get or create a room, returning its member map. */
function getRoom(roomCode) {
  if (!rooms.has(roomCode)) {
    rooms.set(roomCode, new Map());
  }
  return rooms.get(roomCode);
}

/** Remove a client from their room. Clean up empty rooms. */
function removeClient(roomCode, agentName) {
  const room = rooms.get(roomCode);
  if (!room) return;

  room.delete(agentName);

  if (room.size === 0) {
    rooms.delete(roomCode);
    console.log(`[relay] Room '${roomCode}' is now empty and removed`);
  }
}

/** Broadcast a message to all room members except the sender. */
function broadcastToRoom(roomCode, senderName, payload) {
  const room = rooms.get(roomCode);
  if (!room) return;

  const data = JSON.stringify(payload);

  for (const [memberName, ws] of room.entries()) {
    if (memberName === senderName) continue; // don't echo back to sender
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(data);
    }
  }
}

// ─── HTTP health check ────────────────────────────────────────────────────────

// Render and Railway expect an HTTP server on PORT for health checks
const httpServer = http.createServer((req, res) => {
  if (req.url === "/health") {
    const stats = {
      status: "ok",
      rooms: rooms.size,
      clients: [...rooms.values()].reduce((acc, r) => acc + r.size, 0),
      uptime: process.uptime(),
    };
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(stats));
  } else {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("OpenClaw Relay Broker — OK");
  }
});

// ─── WebSocket server ─────────────────────────────────────────────────────────

const wss = new WebSocketServer({ server: httpServer });

wss.on("connection", (ws, req) => {
  // Track which room/agent this socket belongs to (set on join)
  let clientRoom = null;
  let clientName = null;

  // Watchdog: disconnect idle clients
  let lastActivity = Date.now();
  const watchdog = setInterval(() => {
    if (Date.now() - lastActivity > CLIENT_TIMEOUT_MS) {
      console.log(
        `[relay] Timeout: ${clientName}@${clientRoom} — disconnecting`
      );
      ws.terminate();
    }
  }, 30_000);

  const remoteIp =
    req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown";
  console.log(`[relay] New connection from ${remoteIp}`);

  // ── Handle messages ──────────────────────────────────────────────────────

  ws.on("message", (raw) => {
    lastActivity = Date.now();

    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      ws.send(JSON.stringify({ type: "error", message: "Invalid JSON" }));
      return;
    }

    const { type, room, from, message, timestamp, token, to } = msg;

    // ── ping/pong (keepalive) ──────────────────────────────────────────────
    if (type === "ping") {
      ws.send(JSON.stringify({ type: "pong", timestamp: Date.now() }));
      return;
    }

    // ── join ──────────────────────────────────────────────────────────────
    if (type === "join") {
      if (!room || !from || !timestamp || !token) {
        ws.send(
          JSON.stringify({ type: "error", message: "Missing join fields" })
        );
        return;
      }

      if (!verifyToken(room, timestamp, token)) {
        ws.send(JSON.stringify({ type: "error", message: "Auth failed" }));
        ws.close(4001, "Auth failed");
        return;
      }

      // If this agent was already in a room, remove them
      if (clientRoom && clientName) {
        removeClient(clientRoom, clientName);
      }

      clientRoom = room;
      clientName = from;

      const members = getRoom(room);

      // Handle duplicate name: boot the old connection
      if (members.has(from)) {
        const oldWs = members.get(from);
        if (oldWs.readyState === WebSocket.OPEN) {
          oldWs.send(
            JSON.stringify({
              type: "error",
              message: "Replaced by new connection with same name",
            })
          );
          oldWs.close(4002, "Duplicate agent name");
        }
      }

      members.set(from, ws);

      console.log(
        `[relay] '${from}' joined room '${room}' (${members.size} member(s))`
      );

      // Confirm join to this client
      ws.send(
        JSON.stringify({
          type: "joined",
          room,
          from,
          members: [...members.keys()],
          timestamp: Date.now(),
        })
      );

      // Notify other room members
      broadcastToRoom(room, from, {
        type: "presence",
        event: "joined",
        from,
        room,
        timestamp: Date.now(),
      });

      return;
    }

    // ── All other message types require an authenticated session ──────────

    if (!clientRoom || !clientName) {
      ws.send(
        JSON.stringify({
          type: "error",
          message: "Must join a room first",
        })
      );
      return;
    }

    // ── message ───────────────────────────────────────────────────────────
    if (type === "message") {
      if (!message) {
        ws.send(
          JSON.stringify({ type: "error", message: "Empty message body" })
        );
        return;
      }

      const payload = {
        type: "message",
        room: clientRoom,
        from: clientName,
        to: to || null, // optional: addressed to a specific agent
        message,
        timestamp: Date.now(),
      };

      console.log(
        `[relay] Message in '${clientRoom}': ${clientName} → ${to || "all"}`
      );

      broadcastToRoom(clientRoom, clientName, payload);

      // Ack back to sender
      ws.send(JSON.stringify({ type: "ack", timestamp: payload.timestamp }));
      return;
    }

    // ── leave ─────────────────────────────────────────────────────────────
    if (type === "leave") {
      broadcastToRoom(clientRoom, clientName, {
        type: "presence",
        event: "left",
        from: clientName,
        room: clientRoom,
        timestamp: Date.now(),
      });
      removeClient(clientRoom, clientName);
      clientRoom = null;
      clientName = null;
      ws.send(JSON.stringify({ type: "left" }));
      ws.close(1000, "Left room");
      return;
    }

    ws.send(
      JSON.stringify({ type: "error", message: `Unknown type: ${type}` })
    );
  });

  // ── Handle disconnect ────────────────────────────────────────────────────

  ws.on("close", () => {
    clearInterval(watchdog);
    if (clientRoom && clientName) {
      console.log(`[relay] '${clientName}' disconnected from '${clientRoom}'`);
      broadcastToRoom(clientRoom, clientName, {
        type: "presence",
        event: "disconnected",
        from: clientName,
        room: clientRoom,
        timestamp: Date.now(),
      });
      removeClient(clientRoom, clientName);
    }
  });

  ws.on("error", (err) => {
    console.error(`[relay] Socket error (${clientName || "unknown"}):`, err.message);
  });
});

// ─── Start ────────────────────────────────────────────────────────────────────

httpServer.listen(PORT, () => {
  console.log(`[relay] Broker listening on port ${PORT}`);
  console.log(`[relay] Health: http://localhost:${PORT}/health`);
});

// Graceful shutdown
process.on("SIGTERM", () => {
  console.log("[relay] Shutting down...");
  wss.clients.forEach((ws) => ws.close(1001, "Server shutting down"));
  httpServer.close(() => process.exit(0));
});
