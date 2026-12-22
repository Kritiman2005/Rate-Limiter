import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # HTTPS=1 serves over a self-signed certificate (needs: pip install cryptography)
    ssl_context = "adhoc" if os.getenv("HTTPS") == "1" else None
    # Port 5000 is used by AirPlay on macOS, so default to 5050
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5050")), ssl_context=ssl_context)
