---
title: A device code, CIBA request or GNAP grant is unchanged by a request that fails
kind: fixed
issue: 1590
pr: 2798
---
When a request about a device authorization, a CIBA request or a GNAP grant was
answered with a server error, the answer or poll it had made could stay in
effect. It is now undone with the request, so the person or the client can try
again, on any node. Revoking a GNAP grant is the exception: the grant stays
revoked even if the request that revoked it fails.
