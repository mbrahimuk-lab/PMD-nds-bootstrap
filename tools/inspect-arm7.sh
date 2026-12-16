#!/usr/bin/env bash
set -euo pipefail

echo "Upstream revision: $(git -C upstream rev-parse HEAD)"
echo "DEVKITARM=${DEVKITARM:-unset}"
export PATH="${DEVKITARM:-/opt/devkitpro/devkitARM}/bin:$PATH"
for tool in arm-none-eabi-nm arm-none-eabi-objdump; do
  command -v "$tool" || { echo "Missing $tool on PATH=$PATH" >&2; exit 1; }
done

root=upstream/retail/cardenginei
source_file="$root/arm7/source/cardengine.c"
for token in PMD_TELEMETRY_FRAME_COUNTER_V1 'pmd_telemetry_tick();'; do
  grep -Fq "$token" "$source_file" || { echo "Missing $token in $source_file"; exit 1; }
done
echo "Source injection: PRESENT"

failed=0
for variant in arm7 arm7_alt; do
  object="$root/$variant/build/cardengine.o"
  echo "Inspecting $object"
  if [[ ! -s "$object" ]]; then
    echo "Missing or empty object: $object"
    failed=1
    continue
  fi
  prefix="telemetry-report/$variant"
  arm-none-eabi-nm -a -S --defined-only "$object" > "$prefix.symbols"
  arm-none-eabi-objdump -h -dr "$object" > "$prefix.disassembly"
  for symbol in pmd_frame_count myIrqHandlerVBlank; do
    if ! grep -E "[[:space:]]${symbol}$" "$prefix.symbols"; then
      echo "Missing definition of $symbol in $object"
      failed=1
    fi
  done
  sed -n '/<myIrqHandlerVBlank>:/,+24p' "$prefix.disassembly"
  find "$root/$variant" -type f \( -name '*.elf' -o -name '*.map' -o -name '*.ld' \) -print
done
exit "$failed"
