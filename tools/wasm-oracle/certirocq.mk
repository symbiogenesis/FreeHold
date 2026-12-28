# SPDX-License-Identifier: Apache-2.0
# opam loads this through MAKEFILES only for the reviewed CertiRocq release.
# Keep the outer plugin and install recipes serial. The initial "all" runs
# the generated library and theory dependency graphs in that order.
ifndef ORACLE_JOBS
$(error Missing opam job count)
endif
ifeq ($(MAKELEVEL):$(MAKECMDGOALS),0:all)
MAKEFLAGS += -j$(ORACLE_JOBS)
endif

# Both extraction scripts emit files in the current directory before they
# enter their own output directories. Preserve their serial publication order.
ifeq ($(notdir $(CURDIR)),theories)
ExtractionVanilla/extraction.vo: | Extraction/extraction.vo
endif

# The two bootstrap plugins have distinct directories and use the already
# built runtime. Each subproject retains its own .NOTPARALLEL directive.
ifeq ($(notdir $(CURDIR)):$(MAKECMDGOALS),bootstrap:all)
ifneq ($(ORACLE_JOBS),1)
MAKEFLAGS += -j2
endif
endif

# Upstream regenerates the compiler C during both bootstrap and installation.
# Recheck the preprocessed input and compiler bytes on each invocation. The
# store dies with this package build and never enters the installed switch.
ifeq ($(notdir $(CURDIR)),certirocqc)
export CCACHE_DIR := $(CURDIR)/.ccache
export CCACHE_CONFIGPATH := /dev/null
export CCACHE_COMPILERCHECK := content
export CCACHE_NODIRECT := 1
override CCOMPCOMPILER = ccache $(CCOMPILER)
endif
