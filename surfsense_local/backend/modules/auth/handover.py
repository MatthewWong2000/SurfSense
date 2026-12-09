"""Idempotent handover of unowned single-user workspaces to the initial admin."""

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from modules.auth.models import WorkspaceMember, WorkspaceRole
from modules.workspaces.models import Workspace


def assign_unowned_workspaces_to_owner(
    session: Session, owner_user_id: str
) -> list[int]:
    """Grant OWNER on every workspace that has no members yet, inside the caller's transaction."""
    unowned_ids = list(
        session.scalars(
            select(Workspace.id)
            .where(
                ~exists(
                    select(1).where(WorkspaceMember.workspace_id == Workspace.id)
                )
            )
            .order_by(Workspace.id)
        ).all()
    )
    for workspace_id in unowned_ids:
        session.add(
            WorkspaceMember(
                workspace_id=workspace_id,
                user_id=owner_user_id,
                role=WorkspaceRole.OWNER,
            )
        )
    if unowned_ids:
        session.flush()
    return unowned_ids
