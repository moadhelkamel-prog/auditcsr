.PHONY: test demo serve audit lint

test:
	python3 -m unittest discover -s tests -v

demo:
	python3 -m auditcsr demo --memory

serve:
	python3 -m auditcsr serve

audit:
	python3 -m auditcsr audit

lint:
	python3 -m compileall -q auditcsr tests
