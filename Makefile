.PHONY: install uninstall run demo test lint screenshots

install:      ## Install packages, services and the app launcher
	./install.sh

uninstall:    ## Remove launcher and containers (keeps data)
	./uninstall.sh

run:          ## Start Torrent Guard
	python3 launch.py

demo:         ## Interface with simulated VPN and torrent services
	python3 scripts/demo.py

test:         ## Unit tests
	python3 -m unittest discover -s tests -v

lint:         ## ruff, shellcheck and JavaScript syntax
	ruff check .
	shellcheck install.sh uninstall.sh
	node --check web/app.js

screenshots:  ## Regenerate README screenshots (needs Chromium)
	python3 scripts/screenshots.py
