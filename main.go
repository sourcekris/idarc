package main

import (
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/sourcekris/idarc/lib/idarc"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printHelp(stdout)
		return 0
	}

	path := args[0]
	result, err := idarc.IdentifyFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return int(idarc.FileNotFound)
	}

	suffix := ""
	if result.MultipleVolume && result.AV {
		suffix = "  (multiple volume archive + AV-secured/locked)"
	} else if result.MultipleVolume {
		suffix = "  (multiple volume archive)"
	} else if result.AV {
		suffix = "  (AV-secured/locked)"
	}

	fmt.Fprintf(stdout, "Archive type = %s%s (%d)\n", result.Type.String(), suffix, result.Type)
	return int(result.Type)
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, "IDArc Go Port")
	fmt.Fprintln(w, "Syntax: idarc [-h|--help] <archive_name>")
	fmt.Fprintln(w, "Identifies archive formats and returns a corresponding exit code:")
	fmt.Fprintln(w)

	ids := make([]int, 0, len(idarc.PackerNames))
	for id := range idarc.PackerNames {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)

	const cols = 3
	for i, id := range ids {
		name := idarc.PackerNames[idarc.ArchiveType(id)]
		if (i+1)%cols == 0 || i == len(ids)-1 {
			fmt.Fprintf(w, "%3d. %s\n", id, name)
		} else {
			fmt.Fprintf(w, "%3d. %-28s", id, name)
		}
	}
}
