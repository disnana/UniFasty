from unifasty import Runtime

config = Runtime(
    app="main:app",
    listen="127.0.0.1:8443",
    hosts=("127.0.0.1", "localhost"),
)
