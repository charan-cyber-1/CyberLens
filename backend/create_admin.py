
import asyncio
import getpass
import bcrypt

from sqlalchemy import select
from app.database.database import AsyncSessionLocal
from app.models.user import User, UserRole


async def create_admin():
    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip().lower()
    password = getpass.getpass("Admin password: ")
    confirm = getpass.getpass("Confirm password: ")

    if not username or not email:
        print("Username and email are required.")
        return

    if password != confirm:
        print("Passwords do not match.")
        return

    if len(password) < 8:
        print("Use a password with at least 8 characters.")
        return

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12)
    ).decode("ascii")

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(User).where(
                (User.username == username) | (User.email == email)
            )
        )

        if result.scalar_one_or_none():
            print("An account with this username or email already exists.")
            return

        admin = User(
            username=username,
            email=email,
            password_hash=password_hash,
            is_active=True,
            is_verified=True,
            role=UserRole.ADMIN
        )

        db.add(admin)
        await db.commit()

    print("Admin account created successfully!")


if __name__ == "__main__":
    asyncio.run(create_admin())
