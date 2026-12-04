RESULTS_DATA    := $(CURDIR)/run/data
RESULTS_HTML    := $(CURDIR)/run/html
RESULT_OVERVIEW := $(SRC_ROOT)/build/bin/result_overview

.PHONY: results results_gen_only results_check_output

# syncs test data from Pi and generate result overview
# output:  run/data/  - mirror of Pi's ~/wpa3_tester/data/
#          run/html/  - generated HTML site

results: results_check_output
	@test -n "$(PI)" || { echo "Error: PI not set. Usage: make results PI=<address>"; exit 1; }
	@$(SSH) -o ConnectTimeout=5 true 2>&1 || { echo "Error: cannot connect to $(PI_USER)@$(PI)"; exit 1; }
	chown -R $(_REAL_USER): $(SRC_ROOT)/build
	$(MAKE) -C $(SRC_ROOT) build_overview
	mkdir -p $(RESULTS_DATA)
	$(RSYNC) -a --delete --info=progress2 \
		$(PI_USER)@$(PI):$(REMOTE_ABS)/data/ \
		$(RESULTS_DATA)/
	$(MAKE) results_gen_only

results_force:
	rm -rf $(RESULTS_HTML)
	$(MAKE) results

results_gen_only: results_check_output
	$(MAKE) -C $(SRC_ROOT) build_overview
	#rm -rf $(RESULTS_HTML)
	$(RESULT_OVERVIEW) \
		--data_dir   $(RESULTS_DATA) \
		--output_dir $(RESULTS_HTML)
	@echo "==> Results generated: $(RESULTS_HTML)/index.html"

results_check_output:
	@if [ "$$(id -u)" -ne 0 ] && [ -d "$(RESULTS_HTML)" ]; then \
		blocked=$$(find "$(RESULTS_HTML)" \( -type f -o -type d \) ! -writable -print -quit 2>&1); \
		status=$$?; \
		if [ $$status -ne 0 ] || [ -n "$$blocked" ]; then \
			echo "sudo is needed for this (previously generated with root)" >&2; \
			[ -z "$$blocked" ] || echo "Not writable: $$blocked" >&2; \
			exit 1; \
		fi; \
	fi

results_gen_only_force:
	rm -rf $(RESULTS_HTML)
	$(MAKE) results_gen_only
