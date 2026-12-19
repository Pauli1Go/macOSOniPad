# Build real iPadOS 27.3 UIKeyboard host (Mac Catalyst) -> ../out/keyboard/iPadKeyboard.app
SDK := $(shell xcrun --show-sdk-path --sdk macosx)
SCRATCH_DIR ?= $(shell bash -c 'REPO=..; [ -f ../config.env ] && source ../config.env >/dev/null 2>&1; echo "$${SCRATCH_DIR:-../scratch}"')
APP := ../out/keyboard/iPadKeyboard.app
BIN := $(APP)/Contents/MacOS/iPadKeyboard
RES := $(APP)/Contents/Resources

SRCS := IPKInjector.m IPKInputSources.m IPKCandidateEngine.m IPKFocusMonitor.m IPKFloatingButton.m IPKTopBar.m IPKMagicOverlay.m IPKEmojiView.m IPKMain.m
HDRS := IPKInjector.h IPKInputSources.h IPKFocusMonitor.h IPKFloatingButton.h IPKMagicOverlay.h IPKEmojiView.h

CFLAGS := -target arm64-apple-ios18.0-macabi \
          -isysroot "$(SDK)" \
          -iframework "$(SDK)/System/iOSSupport/System/Library/Frameworks" \
          -F "$(SDK)/System/iOSSupport/System/Library/Frameworks" \
          -O2 -Wall -Wextra -Wno-unused-parameter -fobjc-arc

LDFLAGS := -framework UIKit \
           -framework Foundation \
           -framework CoreGraphics \
           -framework ApplicationServices \
           -framework QuartzCore

.PHONY: all clean run

all: $(BIN) stage-layouts
	codesign -f -s - --timestamp=none "$(APP)"
	@echo "[OK] Built $(APP)"

$(BIN): $(SRCS) $(HDRS) Info.plist
	mkdir -p "$(APP)/Contents/MacOS" "$(RES)"
	cp Info.plist "$(APP)/Contents/Info.plist"
	clang $(CFLAGS) $(SRCS) $(LDFLAGS) -o "$(BIN)"

stage-layouts:
	@mkdir -p "$(RES)"
	@if [ ! -f "$(RES)/KBLayouts_iPad.dat" ]; then \
		if [ -f "$(SCRATCH_DIR)/kbdat_24C69/KBLayouts_iPad.dat" ]; then \
			cp "$(SCRATCH_DIR)/kbdat_24C69/KBLayouts_iPad.dat" "$(RES)/"; \
			[ -f "$(SCRATCH_DIR)/kbdat_24C69/KBLayouts_Dynamic.dat" ] && cp "$(SCRATCH_DIR)/kbdat_24C69/KBLayouts_Dynamic.dat" "$(RES)/"; \
			echo "[OK] Staged 24C69 KBLayouts_iPad.dat from $(SCRATCH_DIR)/kbdat_24C69"; \
		else \
			SIM_DAT="$$(find /Library/Developer/CoreSimulator -name 'KBLayouts_iPad.dat' 2>/dev/null | head -n 1 || true)"; \
			if [ -n "$$SIM_DAT" ]; then \
				cp "$$SIM_DAT" "$(RES)/"; \
				SIM_DIR="$$(dirname "$$SIM_DAT")"; \
				[ -f "$$SIM_DIR/KBLayouts_Dynamic.dat" ] && cp "$$SIM_DIR/KBLayouts_Dynamic.dat" "$(RES)/"; \
				echo "[OK] Staged KBLayouts_iPad.dat from Xcode Simulator runtime"; \
			else \
				echo "WARNING: KBLayouts_iPad.dat not found; copy it from iPadOS TextInputUI.framework into $(RES)/"; \
			fi; \
		fi; \
	fi

run: all
	"$(BIN)" --trigger=mouse

clean:
	rm -rf "$(APP)"
