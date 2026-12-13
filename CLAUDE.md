# Qrypta

Quantum-safe reusable KYC wallet for gig workers: one Next.js (App Router, TypeScript) app with the issuer, wallet, verifier and fraud-operator screens plus the backend API routes.

- Design: [docs/details.md](docs/details.md). Build plan: [docs/build-phases.md](docs/build-phases.md). Setup: [docs/setup.md](docs/setup.md).
- Next.js 16 conventions: see [AGENTS.md](AGENTS.md) and `node_modules/next/dist/docs/`.
- Stubs that throw "TODO" belong to later phases; implement them only in their phase.
- Never commit `.env.local` or keys.

## Commands

- `npm run dev`: dev server on http://localhost:3000
- `npm run tunnel`: Cloudflare quick tunnel (https) to the dev server, for phone testing
- `npm test`: Vitest
- `npm run build` / `npm start`: production build and server
- `node scripts/make-icons.mjs`: regenerate placeholder PWA icons

## Checks

gstack:verify: npx tsc --noEmit
gstack:verify: npm test
gstack:verify: npx next build
