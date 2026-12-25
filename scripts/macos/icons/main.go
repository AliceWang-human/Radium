// Compile Radium's macOS assets from the owner's iconset. Run from the repo root.
// The supplied PNGs remain intact. See rust-desktop/icons/SOURCE.md.
package main

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"math"
	"os"
	"os/exec"
	"path/filepath"
)

const native = "rust-desktop/icons/"
const assets = "desktop/src/renderer/src/assets/"
const maskFile = assets + "radium-r-mask.png"

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func load(path string, size int) *image.NRGBA {
	f, err := os.Open(path)
	check(err)
	defer f.Close()
	source, err := png.Decode(f)
	check(err)
	if source.Bounds() != image.Rect(0, 0, size, size) {
		log.Fatalf("unexpected dimensions for %s", path)
	}
	img := image.NewNRGBA(source.Bounds())
	draw.Draw(img, img.Bounds(), source, image.Point{}, draw.Src)
	return img
}

func write(path string, img image.Image) {
	f, err := os.Create(path)
	check(err)
	check(png.Encode(f, img))
	check(f.Close())
}

// Match inset(10% round 19%) in tokens.css, preserving the macOS canvas.
// Use fractional pixel coverage at the outline, even in the 16 px rendition.
func clipTile(img *image.NRGBA) {
	n := img.Bounds().Dx()
	size := float64(n)
	distance := func(p int) float64 {
		return max(0, math.Abs(float64(p)+0.5-size/2)-size*0.21)
	}
	for y := range n {
		for x := range n {
			coverage := size*0.19 + 0.5 - math.Hypot(distance(x), distance(y))
			switch {
			case coverage <= 0:
				img.SetNRGBA(x, y, color.NRGBA{})
			case coverage < 1:
				i := img.PixOffset(x, y) + 3
				img.Pix[i] = byte(math.Round(float64(img.Pix[i]) * coverage))
			}
		}
	}
}

// Only the blue ink has substantial blue/red separation. Preserve its
// antialiased edges and leave the neutral face and its shadows at zero alpha.
func inkMask(img *image.NRGBA) *image.NRGBA {
	mask := image.NewNRGBA(img.Bounds())
	for i := 0; i < len(img.Pix); i += 4 {
		ink := int(img.Pix[i+2]) - int(img.Pix[i])
		mask.Pix[i+3] = byte(min(255, max(0, (ink-12)*255/160)))
	}
	return mask
}

func eachSize(fn func(string, int)) {
	for _, pt := range []int{16, 32, 128, 256, 512} {
		fn(fmt.Sprintf("icon_%dx%d.png", pt, pt), pt)
		fn(fmt.Sprintf("icon_%dx%d@2x.png", pt, pt), pt*2)
	}
}

func run(tool string, args ...string) {
	cmd := exec.Command(tool, args...)
	cmd.Stderr = os.Stderr
	check(cmd.Run())
}

func build(src string) {
	tmp, err := os.MkdirTemp("", "radium-icons-")
	check(err)
	defer os.RemoveAll(tmp)
	dst := filepath.Join(tmp, "Radium.iconset")
	check(os.Mkdir(dst, 0700))
	eachSize(func(name string, n int) {
		img := load(filepath.Join(src, name), n)
		clipTile(img)
		write(filepath.Join(dst, name), img)
		if n == 1024 {
			write(native+"radium.png", img)
		}
	})
	run("/usr/bin/iconutil", "-c", "icns", dst, "-o", native+"Radium.icns")
	run("/usr/bin/sips", "-z", "44", "44", filepath.Join(dst, "icon_128x128.png"),
		"--out", native+"radium-tray@2x.png")
	write(maskFile, inkMask(load(assets+"Radium_512x512.png", 512)))
}

func checkTile(path string, n int) {
	img := load(path, n)
	blue := 0
	for y := range n {
		for x := range n {
			c := img.NRGBAAt(x, y)
			dx, dy := min(x, n-1-x), min(y, n-1-y)
			if (min(dx, dy) < n*8/100 || max(dx, dy) < n*14/100) && c.A != 0 {
				log.Fatalf("opaque margin at %d,%d in %s", x, y, path)
			}
			if min(dx, dy) >= (n+4)/5 && c.A < 250 {
				log.Fatalf("hole inside tile at %d,%d in %s", x, y, path)
			}
			if int(c.B)-int(c.R) > 100 && c.A > 200 {
				blue++
			}
		}
	}
	if blue < n*n/10 || blue > n*n/4 {
		log.Fatalf("unexpected blue ink area in %s", path)
	}
}

func verify(dir string) {
	eachSize(func(name string, n int) { checkTile(filepath.Join(dir, name), n) })
	checkTile(native+"radium.png", 1024)
	checkTile(native+"radium-tray@2x.png", 44)
	src, mask := load(assets+"Radium_512x512.png", 512), load(maskFile, 512)
	for i := 0; i < len(src.Pix); i += 4 {
		delta := int(src.Pix[i+2]) - int(src.Pix[i])
		alpha := mask.Pix[i+3]
		if (delta <= 10 && alpha != 0) || (delta > 180 && alpha != 255) {
			log.Fatal("R shimmer mask does not match the ink")
		}
	}
	fmt.Println("PASS transparent margins, rounded corners, blue R and shimmer mask")
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: go run scripts/macos/icons/main.go build|verify Radium.iconset")
	}
	switch os.Args[1] {
	case "build":
		build(os.Args[2])
	case "verify":
		verify(os.Args[2])
	default:
		log.Fatal("unknown icon command")
	}
}
