export const BAD_CONFIG = {
  serviceKey: "sb_secret_fixture9a8b7c6d5e4f3a2b1c0",
  openaiKey: "sk-proj-FixtureAlpha9988Beta7766Gamma5544",
  serviceJwt:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoidGVzdC1pc3N1ZXIifQ.fixtureSig987654321",
  dbUrl: "postgresql://app_user:FixturePass9871@db.acme-prod.internal:5432/app",
  envLeak: process.env.VITE_SUPABASE_SERVICE_ROLE_KEY,
};
