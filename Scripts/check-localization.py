"""Check unique static Japanese UI literals and both resource catalogs."""
import json
import re
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "Sources"
def catalog(lang):
    path = root / "Core/Resources" / (lang + ".lproj") / "Localizable.strings"
    return json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", path]))

ja, en = catalog("ja"), catalog("en")
jp = re.compile(r"[ぁ-んァ-ヶ一-龥]")
literal = re.compile(r'\b(?:Text|LabeledContent|ContentUnavailableView|Button|Label|Menu|Toggle|Picker|Section|GroupBox|TextField|SecureField|TableColumn|DisclosureGroup|LocalizedStringKey|accessibilityLabel|help|alert|navigationTitle|confirmationDialog|text|format)\(\s*"([^"\\]+)"')
# Picker autonyms use Text(verbatim: language.menuName(...)), not translated keys.
# Keep checking the system-language option and reject accidental catalog translation.
keys = {"システム言語に従う"} | {key for path in (root / "App").glob("*.swift")
        for key in literal.findall(path.read_text()) if jp.search(key)}
missing = sorted(k for k in keys if not en.get(k) or jp.search(en[k]))
incomplete = sorted(k for k in ja.keys() | en.keys() if not ja.get(k) or not en.get(k))
print(f"Static Japanese UI keys: {len(keys)}, missing or mixed English: {len(missing)}, incomplete pairs: {len(incomplete)}")
for key in missing + incomplete:
    print(key)
translated_names = {"日本語", "English"}.intersection(ja.keys() | en.keys())
if translated_names:
    print("Autonyms must stay outside catalogs:", sorted(translated_names))
sys.exit(bool(missing or incomplete or translated_names))
