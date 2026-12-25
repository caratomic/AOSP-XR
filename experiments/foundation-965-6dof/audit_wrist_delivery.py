"""Read-only paired SHM snapshots from adb exec-out cat, no device writes."""
import json, struct, sys
from math import isfinite

def head_relative(q,head,wrist):
    """Apply inverse world_T_head to a point. Forward is negative Z."""
    x,y,z,w=q
    if not abs(sum(v*v for v in q)-1)<0.01:
        return None
    a,b,c=(v-h for v,h in zip(wrist,head))
    u,v,t=2*(y*c-z*b),2*(z*a-x*c),2*(x*b-y*a)
    return [round(k,5) for k in (a-w*u+y*t-z*v,b-w*v+z*u-x*t,c-w*t+x*v-y*u)]

def sample(b):
    if len(b)!=24576 or b[:8192]!=b[8192:16384] or b[16384:20480]!=b[20480:]:
        return
    h=b[16384:]
    if struct.unpack_from('<QI',b)!=(0x5649564548414E44,1) or struct.unpack_from('<II',h)!=(0x56495645,2):
        raise ValueError('SHM ABI')
    if any(q==0 or q%2 for q in (struct.unpack_from('<Q',b,16)[0],struct.unpack_from('<Q',h,8)[0])):
        return
    t=struct.unpack_from('<q',b,32)[0]
    dt=t-struct.unpack_from('<q',h,24)[0]
    if abs(dt)>80000000 or t<=0: return
    def v(blob,off):
        p=struct.unpack_from('<3f',blob,off)
        if not all(map(isfinite,p)): raise ValueError('nonfinite')
        return [round(x,5) for x in p]
    r=dict(t=t,dt=dt,head=v(h,88),flags=struct.unpack_from('<I',h,104)[0])
    r['mono']=struct.unpack_from('<q',b,40)[0]
    q=struct.unpack_from('<4f',h,48)
    for i,key in enumerate('LR'):
        base=64+i*1616
        if struct.unpack_from('<ii',b,base)!=(1,i+1): continue
        def pose(j):
            off=base+56+j*60
            if struct.unpack_from('<i',b,off)[0]==28: return v(b,off+16)
        r[key]=dict(wrist=pose(1),palm=pose(0),index=pose(10),thumb=pose(5),rot=v(b,base+120))
        if r['flags']&8 and r[key]['wrist'] is not None:
            r[key]['view']=head_relative(q,r['head'],r[key]['wrist'])
    return r

if __name__=='__main__':
    last=0
    while True:
        chunk=sys.stdin.buffer.read(24576)
        if not chunk:break
        r=sample(chunk)
        if r and r['t']>last:
            print(json.dumps(r),flush=True)
            last=r['t']
