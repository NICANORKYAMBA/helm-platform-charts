// ruleid: secret-env-with-literal-fallback-js
const apiKey = process.env.API_KEY || "dev-only-not-a-real-key";
// ruleid: secret-env-with-literal-fallback-js
const token = process.env.AUTH_TOKEN ?? "placeholder";

// ok: secret-env-with-literal-fallback-js
const port = process.env.PORT || "8080";
// ok: secret-env-with-literal-fallback-js
const secret = process.env.SESSION_SECRET;
