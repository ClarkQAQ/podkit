# Run in a disposable image after the package index and keyring are ready.
set -e
. /etc/os-release
packages="curl git python3 nodejs nginx"
case "$ID" in
    alpine)
        apk add $packages
        versions() { apk list --installed $packages; }
        upgrade() { apk upgrade $packages; }
        remove() { apk del $packages; }
        installed() { apk info -e "$1"; }
        ;;
    debian|ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        apt-get install -y $packages
        versions() { dpkg-query -W $packages; }
        upgrade() { apt-get install -y --only-upgrade $packages; }
        remove() { apt-get remove --auto-remove -y $packages; }
        installed() { dpkg-query -s "$1" 2>/dev/null | grep -qx 'Status: install ok installed'; }
        ;;
    arch|archarm)
        packages="curl git python nodejs nginx"
        pacman -S --noconfirm $packages
        getent passwd git
        versions() { pacman -Q $packages; }
        upgrade() { pacman -S --needed --noconfirm $packages; }
        remove() { pacman -R --noconfirm git python nodejs nginx; }
        installed() { pacman -Q "$1" >/dev/null 2>&1; }
        ;;
    *) exit 1 ;;
esac

exercise() {
    versions
    for pkg in $packages; do installed "$pkg"; done

    repo=$(mktemp -d)
    git init -q -b main "$repo"
    echo podkit >"$repo/message"
    git -C "$repo" add message
    git -C "$repo" -c user.name=PodKit -c user.email=test@example.invalid commit -qm initial
    git clone -q "$repo" "$repo-copy"
    test "$(git -C "$repo-copy" show HEAD:message)" = podkit
    git --version

    python3 - <<'PY'
import json, pathlib, sqlite3, subprocess
p = pathlib.Path("/tmp/values.json")
p.write_text(json.dumps([6, 7]))
db = sqlite3.connect(":memory:")
assert db.execute("select ? * ?", json.loads(p.read_text())).fetchone() == (42,)
assert subprocess.check_output(["/bin/sh", "-c", "echo ok"]) == b"ok\n"
print("python-ok")
PY
    node -e 'const fs = require("fs")
        const [x, y] = JSON.parse(fs.readFileSync("/tmp/values.json"))
        setTimeout(() => console.log(x * y), 10)' > /tmp/node-result
    grep -qx 42 /tmp/node-result
    node --version

    nginx -t
    nginx -c /tmp/test-nginx.conf -g 'daemon off;' &
    master=$!
    trap 'kill "$master" 2>/dev/null || :' EXIT
    curl -fs --retry 5 --retry-connrefused --retry-delay 1 --max-time 10 \
        http://127.0.0.1:18080/ -o /tmp/response
    test "$(cat /tmp/response)" = podkit
    nginx -c /tmp/test-nginx.conf -s quit
    wait "$master"
    trap - EXIT
    test ! -e /tmp/nginx.pid
    echo nginx-http-ok
}

cat >/tmp/test-nginx.conf <<'EOF'
pid /tmp/nginx.pid;
error_log stderr;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:18080;
        location / { return 200 "podkit"; }
    }
}
EOF
exercise
upgrade
exercise
remove
hash -r
# Arch's package manager itself requires curl.
if command -v pacman >/dev/null; then
    installed curl
    packages="git python nodejs nginx"
fi
for pkg in $packages; do
    if installed "$pkg"; then echo "$pkg still installed"; exit 1; fi
    case "$pkg" in
        python) cmd=python3 ;;
        nodejs) cmd=node ;;
        *) cmd=$pkg ;;
    esac
    if command -v "$cmd" >/dev/null; then echo "$cmd still present"; exit 1; fi
done
echo removal-ok
