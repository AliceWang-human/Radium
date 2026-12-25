# Radium macOS artwork

The project owner supplied `Radium_macOS_AppIcon_Set` for the blue R icon introduced in the v1.0.2 release.

- The Finder and Dock icon uses all ten supplied sizes. Their white rounded tile occupies the centre 80% of the canvas. Transparent margins preserve the intended macOS alignment. Only the running application draws the Dock connection indicator.
- `radium.png` uses the same silhouette at 1024 px. The menu bar uses a 44 px Retina export of the 128 px image at full opacity when running and half opacity when idle.
- The sidebar and update views use the supplied 128 and 512 px PNGs with the same clipping geometry. The alpha mask for the shimmer is derived from the blue ink in the 512 px asset.

Regenerate from the repository root on macOS with the original iconset alongside the checkout. The assets are checked in so ordinary builds need no external artwork.

```sh
go run scripts/macos/icons/main.go build ../Radium_macOS_AppIcon_Set/Radium.iconset
shasum -a 256 rust-desktop/icons/{Radium.icns,radium-tray@2x.png,radium.png} desktop/src/renderer/src/assets/{radium.png,Radium_512x512.png,radium-r-mask.png} > rust-desktop/icons/SHA256SUMS
```

新版蓝色 R 图标由项目方提供。下列原作者授权仅适用于历史图稿。品牌权利由相应权利人保留。

## Historical artwork in the v1.0.1 release

Origami swift by [BearGrandfather/barium-icon](https://github.com/BearGrandfather/barium-icon/tree/9da699b615bc34327a566a10374566fb03ead792), commit 9da699b615bc34327a566a10374566fb03ead792.

The original files are used with their supplied transparency. The original artist has authorized distribution of the sky-blue swift artwork in this project under the GNU General Public License, version 3 or any later version (SPDX-License-Identifier: GPL-3.0-or-later). See LICENSE. This covers the application, sidebar and menu bar icons, their editable originals and generated sizes where included.

图标原作者同意上述天空蓝雨燕图稿按 GPL-3.0-or-later 随项目提供。你可以按该许可复制、修改和再分发图稿。Radium 名称及标识的品牌权利由相应权利人保留。此许可不授予商标权，也不代表官方认可衍生版本。

Brand and trademark rights are reserved by their respective holders. No trademark license or endorsement is implied. This does not limit the rights granted under the GPL to the artwork.
