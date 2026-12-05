.PHONY: install build test benchmark verify run docker-build docker-run

install:
	npm ci

build:
	npm run build

test:
	npm test

benchmark:
	npm run benchmark

verify:
	npm run verify

run:
	npm ci && npm run build && npm test && npm run benchmark && npm start

docker-build:
	docker build -t aegis-voice-safety .

docker-run:
	docker build -t aegis-voice-safety . && docker run --rm -p 8080:8080 aegis-voice-safety
