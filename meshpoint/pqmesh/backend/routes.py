"""Admin-only API, reads included: decrypted text is served here and nowhere else.
SPDX-License-Identifier: MIT"""
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field, StrictBool

from src.api.audit import AuditLogWriter
from src.api.audit.dependencies import get_audit_writer
from src.api.auth.dependencies import require_admin
from src.api.auth.jwt_session import SessionClaims

from .host import node_id
from .service import Refused

router = APIRouter(prefix="/api/pqmesh", tags=["pqmesh"], dependencies=[Depends(require_admin)])
_service = None


def init_routes(service):
    global _service
    _service = service


async def _do(name, *args):
    if _service is None:
        raise HTTPException(503, "pq-mesh isn't running")
    try:
        return await _service.run(getattr(_service, name), *args)
    except Refused as e:
        raise HTTPException(409, str(e)) from e
    except OSError as e:
        raise HTTPException(500, "Couldn't save. Is the disk full?") from e


def _node(value):
    try:
        return node_id(value)
    except ValueError as e:
        raise HTTPException(422, "Enter a node id like !a1b2c3d4") from e


class Identity(BaseModel):
    acknowledge: StrictBool
    replace: StrictBool = False


class Trust(BaseModel):
    code: str = Field(max_length=64)
    name: str = Field("", max_length=40)


class Text(BaseModel):
    text: str = Field(max_length=600)


@router.get("/status")
async def status(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return await _do("status")


@router.post("/identity")
async def identity(req: Identity, claims: SessionClaims = Depends(require_admin),
                   audit: AuditLogWriter = Depends(get_audit_writer)):
    if not req.acknowledge:
        raise HTTPException(422, "Confirm that you may use encryption on these frequencies")
    if _service is not None and _service.state == "ready" and not req.replace:
        raise HTTPException(409, "There is already an identity")
    with audit.timed_action(user=claims.subject, action="pqmesh.identity", params={"replace": req.replace}):
        await _do("new_identity")
    return await _do("status")


@router.post("/nodes/{node}/hello")
async def hello(node: str):
    await _do("hello", _node(node))
    return await _do("status")


@router.post("/nodes/{node}/trust")
async def trust(node: str, req: Trust, claims: SessionClaims = Depends(require_admin),
                audit: AuditLogWriter = Depends(get_audit_writer)):
    nid = _node(node)
    with audit.timed_action(user=claims.subject, action="pqmesh.trust", params={"node": nid}):
        await _do("trust", nid, req.code, req.name.strip())
    return await _do("status")


@router.post("/nodes/{node}/forget")
async def forget(node: str, claims: SessionClaims = Depends(require_admin),
                 audit: AuditLogWriter = Depends(get_audit_writer)):
    nid = _node(node)
    with audit.timed_action(user=claims.subject, action="pqmesh.forget", params={"node": nid}):
        await _do("forget", nid)
    return await _do("status")


@router.get("/nodes/{node}/messages")
async def messages(node: str, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"messages": await _do("read", _node(node))}


@router.post("/nodes/{node}/messages")
async def send(node: str, req: Text):
    nid = _node(node)
    await _do("send", nid, req.text)
    return {"messages": await _do("read", nid)}


@router.post("/nodes/{node}/clear")
async def clear(node: str):
    await _do("clear", _node(node))
    return {"messages": []}
