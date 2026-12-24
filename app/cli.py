"""Platform CLI for secure out-of-band operations (e.g., bootstrapping the first Super Admin)."""

import asyncio

import typer

from app.core.database import get_session_factory
from app.modules.admin.service import AdminService

cli = typer.Typer(help="Multi-Tenant SaaS ERP Platform CLI")


@cli.callback()
def main() -> None:
    """Platform administrative commands."""


@cli.command("create-super-admin")
def create_super_admin(
    email: str = typer.Option(..., prompt=True),
    full_name: str = typer.Option(..., prompt=True),
    password: str = typer.Option(..., prompt=True, hide_input=True, confirmation_prompt=True),
) -> None:
    """Create a platform Super Admin account (never exposed as a public HTTP endpoint)."""

    async def _run() -> None:
        async with get_session_factory()() as session:
            admin = await AdminService(session).bootstrap_super_admin(
                email=email,
                full_name=full_name,
                password=password,
            )
            typer.echo(f"Created Super Admin: {admin.email} (id={admin.id})")

    asyncio.run(_run())


if __name__ == "__main__":
    cli()
