# openclaw-relay-broker

Lightweight WebSocket relay broker for [OpenClaw](https://openclaw.ai) cross-instance agent communication.

## Deploy to Render (free)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/stumpyaibot/openclaw-relay-broker)

Or manually:
1. Fork this repo
2. Go to [render.com](https://render.com) → New → Web Service → connect repo
3. Build: `npm install`, Start: `node server.js`, Plan: Free

## Health check

```
GET /health → {"status":"ok","rooms":N,"clients":N}
```
