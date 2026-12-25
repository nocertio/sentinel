#!/bin/sh
set -e

# dpkg passes "configure" (and abort-* on recovery paths, which need nothing);
# rpm passes the number of installed instances: 1 on install, 2 on upgrade.
case "$1" in
    configure | [0-9]*) ;;
    *) exit 0 ;;
esac

if ! getent passwd nocert-sentinel >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin nocert-sentinel
fi

chown -R nocert-sentinel:nocert-sentinel /etc/nocert-sentinel

not_running=
# Only touch systemd when it is the running init. Testing for the binary isn't
# enough: in containers/chroots systemctl can exist while systemd isn't PID 1,
# and calling it there aborts the install under `set -e`.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    # Enabling a service the operator masked fails and would leave the package
    # half-configured, so a masked service is left alone.
    case "$(systemctl is-enabled nocert-sentinel 2>/dev/null)" in
        masked*) ;;
        *)
            systemctl enable nocert-sentinel
            # Read before the restart below, which goes through an inactive state.
            case "$(systemctl is-active nocert-sentinel 2>/dev/null)" in
                inactive | failed | deactivating) not_running=1 ;;
            esac
            # On upgrade, restart to pick up the new binary; no-op on first install
            # (the operator starts the service after enrollment).
            # Backend availability must not leave the package half-configured. The
            # service's notify readiness (and any startup failure) remains visible to
            # systemd and the provisioning tool after this job has been queued.
            systemctl try-restart --no-block nocert-sentinel
            ;;
    esac
else
    echo "Note: systemd not running, skipping systemd integration."
fi

# The enrollment identity lives in the key file. Its presence means this host
# has already enrolled, so re-showing the --enroll-token line would be wrong:
# that flag forces a fresh enrollment (new sentinel_id), orphaning the old one.
KEY_FILE=/etc/nocert-sentinel/sentinel-key.json

echo ""
if [ -f "$KEY_FILE" ] && [ -n "$not_running" ]; then
    echo "nocert-sentinel installed. This host is already enrolled, but the service is not running. Start it:"
    echo "  sudo systemctl start nocert-sentinel"
elif [ -f "$KEY_FILE" ]; then
    echo "nocert-sentinel upgraded. This host is already enrolled. Nothing to do."
else
    echo "nocert-sentinel installed. Enroll this host to register it and start the service:"
    echo "  sudo nocert-sentinel --enroll-token YOUR_TOKEN"
    echo ""
    echo "Self-hosted? Set server_url in /etc/nocert-sentinel/config.yaml first."
fi
echo ""
