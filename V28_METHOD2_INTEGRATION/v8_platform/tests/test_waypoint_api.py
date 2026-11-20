import pytest
from fastapi.testclient import TestClient
from app.app import app, controller


@pytest.mark.parametrize('family',['SPOOFING','FDI','DOS','EAVESDROPPING','REPLAY'])
def test_online_waypoint_full_cycle_does_not_touch_legacy(family):
    client=TestClient(app)
    previous=controller.manager.runtime
    response=client.post('/api/waypoint/runs',json={'family':family,'sender':4,'attacker':7,'receiver':15})
    assert response.status_code==201
    token=response.json()['token']
    for i in range(20):
        response=client.post(f'/api/waypoint/runs/{token}/step')
        assert response.status_code==200
        data=response.json()
        assert data['record']['family_index']==i+1
        assert data['record']['receiver_id']==15
        assert data['trajectory'] and data['events']
    assert data['record']['task_status']=='COMPLETED'
    assert client.post(f'/api/waypoint/runs/{token}/step').status_code==409
    assert controller.manager.runtime is previous
    assert client.get(f'/api/waypoint/runs/{token}').status_code==200
    assert client.delete(f'/api/waypoint/runs/{token}').status_code==200
    assert client.get(f'/api/waypoint/runs/{token}').status_code==404


def test_api_rejects_conflicting_roles_and_invalid_configuration():
    client=TestClient(app)
    for body in ({'sender':2},{'family':'UNKNOWN'},{'flood_pps':10001},{'dos_threshold_pps':0}):
        assert client.post('/api/waypoint/runs',json=body).status_code==422
