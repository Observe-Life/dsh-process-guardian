#!/bin/bash
# 守卫插件承诺验收：一次性容器里跑 harness。
# 用法：bash acceptance-run.sh          → 跑完删容器
#       PG_KEEP=1 bash acceptance-run.sh → 保留容器（手动 docker rm -f dsh-guard-test）
set -u
IMG=ghcr.io/observe-life/dsh@sha256:ee1ee680d5f9a4cddea88df2596772c7aeef144090f598068b482c79799843ff
NAME=dsh-guard-test
ROOT=/tmp/dsh-guard-test
EXPECTED_VERSION=${EXPECTED_VERSION:-0.3.3}

docker rm -f "$NAME" >/dev/null 2>&1 || true
mkdir -p "$ROOT/out"

# 钉住「宿主机上暂存的副本」哈希：容器里跑的那份必须与它逐字节一致
EXPECTED_HASH=$(sha256sum "$ROOT/plugin/index.js" | awk "{print \$1}")
[ -n "$EXPECTED_HASH" ] || { echo "无法计算暂存副本哈希"; exit 1; }
echo "[staged] index.js=$EXPECTED_HASH"

docker run -d --rm --name "$NAME" --network none -v "$ROOT:/test" --entrypoint sleep "$IMG" 3600 >/dev/null

docker exec "$NAME" bash -lc '
  set -e
  mkdir -p /test/node_modules
  ln -sfn /usr/local/lib/node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai /test/node_modules/@deepseek-ai
  ln -sfn /test/plugin /test/node_modules/dsh-process-guardian
  node -e "import(\"/test/node_modules/dsh-process-guardian/index.js\").then(m=>console.log(\"plugin import ok: \"+m.name))"
' || { echo "容器内布局失败"; docker rm -f "$NAME" >/dev/null 2>&1; exit 2; }

echo "--- 静态事实检查 ---"
docker exec -e EXPECTED_VERSION="$EXPECTED_VERSION" -e EXPECTED_HASH="$EXPECTED_HASH" "$NAME" bash -lc '
  VERSION=$(node -p "require(\"/test/plugin/package.json\").version")
  MAIN=$(node -p "require(\"/test/plugin/package.json\").main")
  BUILD=$(node -p "require(\"/test/plugin/package.json\").scripts?.build ?? \"none\"")
  DISABLED=$(grep -c "disabled:" /test/plugin/cordis.patch.yml || true)
  HASH=$(sha256sum /test/plugin/index.js | awk "{print \$1}")
  echo "[pkg] version=$VERSION main=$MAIN build=$BUILD"
  echo "[patch] disabled 行数=$DISABLED"
  echo "[hash] index.js=$HASH"
  [ -n "$HASH" ] || { echo "哈希为空，检查脚本写错"; exit 3; }
  [ "$VERSION" = "$EXPECTED_VERSION" ] || { echo "版本不符：期望 $EXPECTED_VERSION 实际 $VERSION"; exit 4; }
  [ "$HASH" = "$EXPECTED_HASH" ] || { echo "哈希不符：容器内 $HASH ≠ 暂存 $EXPECTED_HASH"; exit 7; }
  [ "$MAIN" = "index.js" ] || { echo "main 不是 index.js"; exit 5; }
  [ "$DISABLED" = "0" ] || { echo "补丁里出现 disabled 行，不再是加法插件"; exit 6; }
'

echo "--- 跑用例矩阵 ---"
docker exec -e HOME=/test/out/home --user 0 "$NAME" node /test/harness.mjs
RC=$?
echo "harness exit=$RC"
docker exec "$NAME" cat /test/out/summary.json > "$ROOT/summary.json" 2>/dev/null || true

if [ "${PG_KEEP:-0}" = "1" ]; then
  echo "容器已保留：docker exec -it $NAME bash"
else
  docker rm -f "$NAME" >/dev/null 2>&1 || true
fi
exit $RC
