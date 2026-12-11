# SnapDragon-APK-Analysis

## Semantic analysis

The `semantic-decompilation` branch runs a reproducible static analysis of the verified SnapTube base APK. The workflow validates the assembled APK SHA-256 before extraction, produces JADX Java output plus Apktool resources, manifest and Smali, and records native ELF/symbol/string inventories.

Completed analysis bundles are published as **draft GitHub Releases** in this repository, with a separate SHA-256 checksum file. JADX output may contain recoverable decompilation gaps; use Smali and runtime evidence to validate critical behavior. Native inventories are not full native decompilation.
