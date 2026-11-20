"""
run.py
=======
Application entry point. Never run this file with debug=True in production.
"""

from app import create_app

app = create_app()

if __name__ == "__main__":
    # host="127.0.0.1" to bind only to localhost (not all interfaces)
    app.run(host="127.0.0.1", port=5000, debug=False)
