.PHONY: install validate test convert all deploy-dry-run clean

install:
	pip install -r requirements.txt

validate:
	python -m dac validate

test:
	pytest -q

convert:
	python -m dac convert

all: validate test convert

deploy-dry-run: convert
	python -m dac deploy --dry-run

clean:
	rm -rf build .pytest_cache
