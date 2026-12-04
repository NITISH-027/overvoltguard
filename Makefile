.PHONY: test lint cover run
export PYTHONPATH := src:.
export PYTHONDONTWRITEBYTECODE := 1

test:
	python3 -W ignore -m unittest discover -s tests -t .

lint:
	python3 tools/lint_ast.py

cover:
	python3 -m coverage run -m unittest discover -s tests -t . && python3 -m coverage report

run:
	python3 render_start.py
