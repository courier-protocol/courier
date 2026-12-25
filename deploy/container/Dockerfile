# Image of the Courier gateway: one static program and the certificates of the public authorities.
# No shell, no package manager, no library. `build.sh` compiles the program and calls this file.
#
# The stage only copies, so an image for another processor needs no emulation.
# Base: gcr.io/distroless/static-debian13:nonroot, index digest for amd64 and arm64.
FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY courier-gateway /courier-gateway
COPY LICENSE /LICENSE
# D-Bus checks this number against the policy of the host. README.md, "Prepare the host".
USER 65532:65532
ENTRYPOINT ["/courier-gateway"]
