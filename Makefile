# Quick check: vet and unit tests (the swtpm test skips if swtpm is missing).
smoke:
	go vet ./...
	go test -count=1 ./...

# Full run: build, run every scenario and attack on two swtpm instances, then
# re-verify the saved results offline.
demo:
	go build -o bin/evalgate ./cmd/evalgate
	./bin/evalgate demo --out results
	./bin/evalgate verify --results "$$(ls -d results/*/ | tail -1)"

clean:
	rm -rf bin

.PHONY: smoke demo clean

# Re-verify the saved run's evidence, decisions, log and publication without a TPM.
check:
	go build -o bin/evalgate ./cmd/evalgate
	./bin/evalgate verify --results results/20261219-185342
	python3 -I audit/independent_verify.py results/20261219-185342

# Quasi-out-of-sample test of the frozen P2 policy (see docs/VALIDATION.md).
oos:
	go run ./experiments/oos

.PHONY: check oos
