# Recorded output of the official operator

`outputs/` holds what the official `keycloak-operator`, at the release in
`hack/upstream-watch/release`, builds for the resources in `inputs/`: the admin
Secret, both Services, the StatefulSet, the Ingress, the NetworkPolicy and the
import Jobs. `../recorded.rs` compares our builders with it.

Do not edit `outputs/` by hand. Change an input, or the release, and record
again with `record/record.sh <work directory>`, which compiles the operator from
its source and calls its own builders (`record/Record.java`).

What differs from a running official operator:

* The cluster is a mock, in which every referenced Secret and ConfigMap exists.
* The operator has no `HTTP_PROXY`, `HTTPS_PROXY` or `NO_PROXY` set. The
  official one copies these to the server, and ours does not.
* The image is the release image, `quay.io/keycloak/keycloak`.
