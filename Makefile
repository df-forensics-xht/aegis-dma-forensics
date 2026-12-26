.PHONY: all audit bench test

all: audit bench test

audit:
	python scripts/audit_dmar_ivrs.py

bench:
	python experiments/run_aegis_benchmarks.py

test:
	python experiments/run_fault_injection.py
