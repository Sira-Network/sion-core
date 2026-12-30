.PHONY: check test-scripts status

check: test-scripts

test-scripts:
	@bash scripts/test-runners.sh

status:
	@git status -sb
	@echo "Recent SION runs ($$HOME/.cache/sion-runs):"
	@ls -1t "$${SION_RUN_LOGS:-$$HOME/.cache/sion-runs}"/*.status.json 2>/dev/null | head -n 5 || echo "  (none)"
