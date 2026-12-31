import os

# ruleid: secret-env-with-literal-fallback
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-not-a-real-key")
# ruleid: secret-env-with-literal-fallback
DB_PASSWORD = os.getenv("DB_PASSWORD", "changeme")

# ok: secret-env-with-literal-fallback
SECRET_KEY = os.environ.get("SECRET_KEY")
# ok: secret-env-with-literal-fallback
APP_ENV = os.environ.get("APP_ENV", "development")
