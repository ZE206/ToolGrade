import asyncio
import hashlib
import json
from typing import Any

import psycopg
from mcp import ClientSession, types
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client


class ManifestFetchError(RuntimeError):
    """Raised when a remote MCP server cannot be crawled cleanly."""


def _flatten_exceptions(exc: BaseException) -> list[str]:
    """Recursively unwrap nested ExceptionGroups to show the real leaf error."""
    if isinstance(exc, BaseExceptionGroup):
        items: list[str] = []
        for sub in exc.exceptions:
            items.extend(_flatten_exceptions(sub))
        return items
    return [f"{type(exc).__name__}: {exc}"]


async def _collect_all_tools(session: ClientSession) -> list[dict[str, Any]]:
    """Call initialize and paginate through all tools/list pages."""
    await session.initialize()

    all_tools: list[dict[str, Any]] = []
    seen_cursors: set[str] = set()
    cursor: str | None = None

    while True:
        if cursor is None:
            result = await session.list_tools()
        else:
            result = await session.list_tools(
                params=types.PaginatedRequestParams(cursor=cursor)
            )

        for tool in result.tools:
            all_tools.append(
                tool.model_dump(mode="json", exclude_none=True, by_alias=True)
            )

        cursor = getattr(result, "next_cursor", None) or getattr(
            result, "nextCursor", None
        )
        if not cursor:
            break
        if cursor in seen_cursors:
            raise ManifestFetchError(f"Pagination cycle detected on cursor={cursor!r}")
        seen_cursors.add(cursor)

    return all_tools

async def _fetch_with_streamable_http(url: str, timeout: float) -> list[dict[str, Any]]:
    async def _run() -> list[dict[str, Any]]:
        async with streamable_http_client(url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                return await _collect_all_tools(session)

    return await asyncio.wait_for(_run(), timeout=timeout)


async def _fetch_with_sse(url: str, timeout: float) -> list[dict[str, Any]]:
    async def _run() -> list[dict[str, Any]]:
        async with sse_client(url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                return await _collect_all_tools(session)

    return await asyncio.wait_for(_run(), timeout=timeout)


async def fetch_manifest(url: str, timeout: float = 10.0) -> tuple[str, dict[str, Any]]:
    """
    Passively fetch a remote MCP server's tools/list manifest.

    Returns:
        (transport, raw_manifest_dict) where transport is 'streamable_http' or 'sse'.
    Raises:
        ManifestFetchError if both transports fail or time out.
    """
    errors: dict[str, str] = {}

    for transport_name, fetcher in (
        ("streamable_http", _fetch_with_streamable_http),
        ("sse", _fetch_with_sse),
    ):
        try:
            tools = await fetcher(url, timeout)
            return transport_name, {"tools": tools}
        except asyncio.TimeoutError:
            errors[transport_name] = f"timeout after {timeout}s"
        except BaseExceptionGroup as eg:
            errors[transport_name] = "; ".join(_flatten_exceptions(eg))
        except Exception as exc:
            errors[transport_name] = f"{type(exc).__name__}: {exc}"

    raise ManifestFetchError(f"Failed to crawl {url}: {errors}")


def canonicalize(manifest: dict[str, Any]) -> str:
    normalized = {
        **manifest,
        "tools": sorted(manifest.get("tools", []), key=lambda t: t.get("name", "")),
    }
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def hash_manifest(canonical_json: str) -> str:
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def upsert_crawl(
    conn: psycopg.Connection,
    slug: str,
    url: str,
    transport: str,
    canonical_json: str,
    tool_count: int,
    manifest_hash: str,
) -> tuple[int, bool]:
    """
    Store a crawl snapshot in `manifests` (if new) and update `mcp_servers`.

    Returns:
        (manifest_id, is_new) where is_new is True if a new manifest row was inserted.
    """
    with conn.cursor() as cur:
        # 1. Insert snapshot only if (source_type, source_ref, manifest_hash) is new
        cur.execute(
            """
            INSERT INTO manifests (source_type, source_ref, raw_manifest, tool_count, manifest_hash)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (source_type, source_ref, manifest_hash) DO NOTHING
            RETURNING id
            """,
            ("remote_mcp", url, canonical_json, tool_count, manifest_hash),
        )
        row = cur.fetchone()
        is_new = row is not None

        # 2. If it already existed, fetch its existing id
        if is_new:
            manifest_id = row[0]
        else:
            cur.execute(
                """
                SELECT id FROM manifests
                WHERE source_type = %s AND source_ref = %s AND manifest_hash = %s
                """,
                ("remote_mcp", url, manifest_hash),
            )
            manifest_id = cur.fetchone()[0]

        # 3. Update the live server directory row
        # 3. Update the live server directory row
        cur.execute(
            """
            INSERT INTO mcp_servers (slug, endpoint_url, transport, is_active, last_crawled_at, last_manifest_id)
            VALUES (%s, %s, %s, TRUE, NOW(), %s)
            ON CONFLICT (slug) DO UPDATE SET
                endpoint_url = EXCLUDED.endpoint_url,
                transport = EXCLUDED.transport,
                is_active = TRUE,
                last_crawled_at = NOW(),
                last_manifest_id = EXCLUDED.last_manifest_id
            """,
            (slug, url, transport, manifest_id),
        )

    return manifest_id, is_new

from pathlib import Path


def load_seeds_url(path: Path | str = Path(__file__).parent / "crawler.txt"):
    seeds: list[tuple[str, str]] = []
    for raw_line in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        slug, url = [part.strip() for part in line.split(",", 1)]
        seeds.append((slug, url))
    return seeds

if __name__ == "__main__":

    async def crawl_all() -> None:
        seeds = load_seeds_url()
        dsn = "host=127.0.0.1 port=5432 dbname=toolgrade user=toolgrade password=toolgrade"

        with psycopg.connect(dsn) as conn:
            for slug, url in seeds:
                # Checks  if url is dead  or non responsive so that u can jump to next
                try:
                    transport, manifest = await fetch_manifest(url, timeout=10.0)
                except ManifestFetchError as exc:
                    print(f"[FAIL] {slug} -> {exc}")
                    continue

                canonical = canonicalize(manifest)
                m_hash = hash_manifest(canonical)

                manifest_id, is_new = upsert_crawl(
                    conn=conn,
                    slug=slug,
                    url=url,
                    transport=transport,
                    canonical_json=canonical,
                    tool_count=len(manifest["tools"]),
                    manifest_hash=m_hash,
                )
                print(
                    f"[{'NEW' if is_new else 'UNCHANGED'}] {slug} | "
                    f"Transport: {transport} | Tools: {len(manifest['tools'])} "
                    f"| manifest_id={manifest_id}"
                )

    asyncio.run(crawl_all())