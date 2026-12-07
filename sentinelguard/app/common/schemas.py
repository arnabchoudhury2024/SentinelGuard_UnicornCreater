from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    error: str
    detail: str
    correlation_id: str
