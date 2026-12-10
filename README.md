
# Groq API Manager

A Groq API Key rotation gateway.

## Features

- Multiple Groq API Keys
- Automatic 429 detection
- Automatic API Key rotation
- Automatic cooldown recovery
- Priority-based API selection
- PostgreSQL persistence
- Admin dashboard
- Request history
- OpenAI-compatible Chat Completions endpoint

## Installation

Install dependencies:

npm install

Configure environment variables:

ADMIN_PASSWORD
GATEWAY_API_TOKEN
DATABASE_URL

Start:

npm start

## API

POST /v1/chat/completions

Authorization: Bearer YOUR_GATEWAY_API_TOKEN

## Deployment

Deploy using Render Blueprint and configure
the required environment variables.
