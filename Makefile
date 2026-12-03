.PHONY: test run bench docker-build docker-run

test:
	python -m pytest -v

bench:
	python -m src.cli --calls 100000 --workers 1

run: test bench

docker-build:
	docker build -t yubi-voice-safety .

docker-run: docker-build
	docker run --rm yubi-voice-safety
