class AppError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)


def not_found(what: str = "Ressource") -> AppError:
    return AppError(404, "not_found", f"{what} introuvable.")


def conflict(code: str, message: str) -> AppError:
    return AppError(409, code, message)


def invalid(message: str, code: str = "validation_error") -> AppError:
    return AppError(422, code, message)
