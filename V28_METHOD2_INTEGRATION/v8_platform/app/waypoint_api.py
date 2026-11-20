"""Separate API namespace: never mutates the historical PlatformRuntime run."""
from collections import OrderedDict
from threading import RLock
from uuid import uuid4
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict
from swarm_sim.waypoint_demo import WaypointConfig, WaypointRuntime
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime

router = APIRouter(prefix='/api/waypoint',tags=['WAYPOINT_DEMO'])
runs = OrderedDict()
lock = RLock()


class CreateWaypointRun(BaseModel):
    model_config = ConfigDict(extra='forbid')
    family: str = 'SPOOFING'
    seed: int = 2201
    sender: int = 1
    attacker: int = 2
    receiver: int = 3
    dos_threshold_pps: float = 8
    flood_pps: int = 12
    speed_mps: float = 14


@router.post('/runs',status_code=201)
def create(request: CreateWaypointRun):
    try:
        runtime = EavesOperatorHoldRuntime if request.family == 'EAVESDROPPING' else WaypointRuntime
        rt=runtime(WaypointConfig(**request.model_dump()))
    except ValueError as exc:
        raise HTTPException(422,str(exc)) from exc
    with lock:
        token=str(uuid4())
        runs[token]=rt
        # Bounded independent sessions; historical runtime unaffected.
        while len(runs)>32:
            runs.popitem(last=False)
        return {'token':token,'run_id':rt.run_id,'config':rt.export()['config'],'state':rt.snapshot()}


@router.post('/runs/{token}/step')
def step(token: str):
    with lock:
        rt=runs.get(token)
        if rt is None:
            raise HTTPException(404,'Waypoint run not found')
        if len(rt.records)>=20:
            raise HTTPException(409,'Waypoint scenario completed')
        record=rt.step_demo()
        return {'record':record,'trajectory':rt.trajectories[record['trajectory_ref']],
                'events':[e for e in rt.events if e['event_id'] in record['event_ids']],
                'config':rt.export()['config'],'complete':len(rt.records)==20}


@router.get('/runs/{token}')
def get(token: str):
    with lock:
        if token not in runs:
            raise HTTPException(404,'Waypoint run not found')
        return runs[token].export()


class OperatorStop(BaseModel):
    model_config = ConfigDict(extra='forbid')
    operator_id: str = 'operator:ui'


@router.post('/runs/{token}/operator-stop-follow')
def operator_stop(token: str, request: OperatorStop):
    with lock:
        rt = runs.get(token)
        if rt is None:
            raise HTTPException(404, 'Waypoint run not found')
        if not isinstance(rt, EavesOperatorHoldRuntime) or len(rt.records) != 10 or rt.stop_event_id:
            raise HTTPException(409, 'Stop follow is available at the protection-stage boundary')
        if not request.operator_id.startswith('operator:') or not request.operator_id[9:].strip():
            raise HTTPException(422, 'Explicit operator identity required')
        # Two independent actions, ordered by the scenario operator controller.
        rt.set_phase('PROTECTED')
        try:
            events = rt.operator_stop_follow(request.operator_id)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {'state':rt.snapshot(), 'events':events, 'sample':rt.samples[-1]}


@router.delete('/runs/{token}')
def remove(token: str):
    with lock:
        runs.pop(token,None)
    return {'removed':True}
