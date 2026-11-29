# Checks the generator cannot derive from the workflows, spliced into scripts/preflight.sh by its generator.
# actionlint runs in no workflow; the G11 self-check, the release IR check and the public text check
# are workflow steps the generator lists as not runnable here (runner paths, runner-only values).

# @quick
step "actionlint"
need actionlint "brew install actionlint"
actionlint .github/workflows/*.yml

step "ci.yml / float-environment: ALICE-Law G11 self-check (the four G11 checks at the pinned revision)"
(
  rev=$(awk '$1 == "rev" { print $2 }' .github/shared-files-pin)
  law=$(mktemp -d)
  trap 'rm -rf "$law"' EXIT
  git -c core.autocrlf=false clone --quiet --filter=blob:none https://github.com/ext-sakamoro/ALICE-Law.git "$law/alice-law"
  git -C "$law/alice-law" checkout --quiet --detach "$rev"
  python3 "$law/alice-law/scripts/g11_self_check.py" --repo . --name ALICE-Sign
)

step "g3-ir.yml: no negated fma result in the release IR (this host's target)"
python3 scripts/fneg_fma_ir_check.py --package alice-sign --all-features --findings-only

step "public-text.yml: Public text (ALICE-Law checker at the pin)"
scripts/public_text.sh
