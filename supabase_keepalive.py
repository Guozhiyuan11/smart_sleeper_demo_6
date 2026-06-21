import os
import psycopg

DATABASE_URL = os.environ.get("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not set")

SQL = """
insert into public.keep_alive (id, last_ping)
values (1, now())
on conflict (id)
do update set last_ping = excluded.last_ping;
"""

with psycopg.connect(DATABASE_URL) as conn:
    with conn.cursor() as cur:
        cur.execute(SQL)
    conn.commit()

print("Supabase keep-alive ping completed.")