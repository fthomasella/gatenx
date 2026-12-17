.PHONY: setup test security policy artifacts e2e features benchmark lab run run-gateway run-intel run-scanner run-dashboard run-status clean

setup:
	@./setup.sh

test: security policy artifacts e2e features

security:
	@source .venv/bin/activate && python tests/test_security.py

policy:
	@source .venv/bin/activate && python tests/test_policy_and_arch.py

artifacts:
	@source .venv/bin/activate && python tests/test_artifact_defense.py

lab:
	@source .venv/bin/activate && python labs/artifact_test_server.py --host 0.0.0.0 --port 8090

e2e:
	@source .venv/bin/activate && python tests/test_e2e.py

features:
	@source .venv/bin/activate && python tests/test_features.py

benchmark:
	@source .venv/bin/activate && python tests/benchmark_injection.py

run:
	@source .venv/bin/activate && python -m gatenx

run-gateway:
	@source .venv/bin/activate && python -m gatenx.gateway

run-intel:
	@source .venv/bin/activate && python -m gatenx.intel

run-scanner:
	@source .venv/bin/activate && python -m gatenx.scanner

run-dashboard:
	@source .venv/bin/activate && python -m gatenx.dashboard

run-status:
	@source .venv/bin/activate && python -m gatenx.status

clean:
	@rm -rf .venv logs __pycache__ gatenx/__pycache__ tests/__pycache__
	@echo "Cleaned."
