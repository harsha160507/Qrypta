// Demo bank login for the mock worker Ravi. Public on purpose: the wallet and issuer
// pages prefill it so the demo needs no typing. A real bank login (net banking, OTP)
// would replace /api/bank/login; nothing here is a real credential.
export const DEMO_BANK_LOGIN = { username: "ravi", password: "pune-gig-2026" } as const;
