// Package web embeds Verity's built frontend bundles and built-in asset packs
// so the server ships as a single binary with no runtime Node.js dependency.
package web

import (
	"embed"
	"io/fs"
)

// FS holds the widget bundle, dashboard bundle and built-in asset packs.
//
//go:embed widget/dist widget/dist/widget.js widget/dist/widget.css dashboard/dist assets/packs assets/packs/manifest.json
var FS embed.FS

// WidgetFS is rooted at the widget bundle directory (widget.js, widget.css).
func WidgetFS() fs.FS {
	sub, err := fs.Sub(FS, "widget/dist")
	if err != nil {
		panic(err)
	}
	return sub
}

// DashboardFS is rooted at the dashboard bundle directory.
func DashboardFS() fs.FS {
	sub, err := fs.Sub(FS, "dashboard/dist")
	if err != nil {
		panic(err)
	}
	return sub
}

// PacksFS is rooted at the built-in asset packs directory (manifest.json + PNGs).
func PacksFS() fs.FS {
	sub, err := fs.Sub(FS, "assets/packs")
	if err != nil {
		panic(err)
	}
	return sub
}
