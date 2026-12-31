"""Auth endpoints aligned with docs/API_CONTRACTS.md."""

from fastapi import APIRouter, Depends, status

from app.core.security import AuthenticatedUser, get_current_user
from app.schemas.auth import AuthLoginRequest, AuthRegisterRequest, AuthSessionResponse
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])
auth_service = AuthService()


@router.post("/register", response_model=AuthSessionResponse, status_code=status.HTTP_201_CREATED)
async def register(body: AuthRegisterRequest) -> AuthSessionResponse:
    return auth_service.register(body)


@router.post("/login", response_model=AuthSessionResponse)
async def login(body: AuthLoginRequest) -> AuthSessionResponse:
    return auth_service.login(body)


@router.get("/me")
async def read_me(user: AuthenticatedUser = Depends(get_current_user)) -> dict[str, str | None]:
    return {
        "userId": user.user_id,
        "email": user.email,
        "role": user.role,
        "workspaceId": user.workspace_id,
    }


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout() -> dict[str, bool]:
    return {"loggedOut": True}
