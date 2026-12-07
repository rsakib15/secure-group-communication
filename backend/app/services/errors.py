class RelayError(Exception):
    """A request the relay refuses. `code` is a short reason shown to the client."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code
