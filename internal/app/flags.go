package app

import (
	"errors"
	"flag"
	"fmt"
	"strings"
)

func isSingleDashOption(arg string) bool {
	return len(arg) >= 2 && arg[0] == '-' && arg[1] != '-'
}

func rejectShortOption(arg string) error {
	return fmt.Errorf("不支持单连字符选项 %q，请统一使用双连字符长选项（--<选项名>），可用 --help 查看参数", arg)
}

func newLongFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	configureLongFlagSet(fs)
	return fs
}

func configureLongFlagSet(fs *flag.FlagSet) {
	fs.Usage = func() {
		out := fs.Output()
		if fs.Name() != "" {
			fmt.Fprintf(out, "用法: xrayctl %s [选项]\n", fs.Name())
		}
		printLongFlagDefaults(fs)
	}
}

func printLongFlagDefaults(fs *flag.FlagSet) {
	out := fs.Output()
	fs.VisitAll(func(f *flag.Flag) {
		var b strings.Builder
		fmt.Fprintf(&b, "  --%s", f.Name)
		name, usage := flag.UnquoteUsage(f)
		if len(name) > 0 {
			b.WriteByte(' ')
			b.WriteString(name)
		}
		if b.Len() <= 4 {
			b.WriteByte('\t')
		} else {
			b.WriteString("\n    \t")
		}
		b.WriteString(strings.ReplaceAll(usage, "\n", "\n    \t"))
		if !isZeroFlagDefault(f) {
			if g, ok := f.Value.(flag.Getter); ok {
				if _, isStr := g.Get().(string); isStr {
					fmt.Fprintf(&b, " (默认 %q)", f.DefValue)
				} else {
					fmt.Fprintf(&b, " (默认 %v)", f.DefValue)
				}
			} else {
				fmt.Fprintf(&b, " (默认 %v)", f.DefValue)
			}
		}
		fmt.Fprintln(out, b.String())
	})
}

func isZeroFlagDefault(f *flag.Flag) bool {
	if g, ok := f.Value.(flag.Getter); ok {
		switch g.Get().(type) {
		case string:
			return f.DefValue == ""
		case bool:
			return f.DefValue == "false"
		case int, int64, uint, uint64, float64:
			return f.DefValue == "0"
		}
	}
	return f.DefValue == "" || f.DefValue == "false" || f.DefValue == "0"
}

// parseLongFlags enforces GNU-style double-hyphen long options (--<name>) for
// all FlagSets, rejecting single-hyphen forms such as -h, -f, or -port while
// preserving flag values that themselves begin with a hyphen (e.g. --tag -1).
func parseLongFlags(fs *flag.FlagSet, args []string) error {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			break
		}
		if isSingleDashOption(arg) {
			return rejectShortOption(arg)
		}
		raw := arg[2:]
		name, _, hasEq := strings.Cut(raw, "=")
		if name == "" || name[0] == '-' || name[0] == '=' {
			return fmt.Errorf("无效选项语法 %q，请使用 --<选项名> 或 --help 查看参数", arg)
		}
		if name == "help" {
			if hasEq {
				return errors.New("选项 --help 不接受参数值，请直接使用 --help")
			}
			fs.Usage()
			return flag.ErrHelp
		}
		f := fs.Lookup(name)
		if f == nil {
			return fmt.Errorf("未知选项 --%s，请使用 --help 查看说明", name)
		}
		bf, ok := f.Value.(boolFlag)
		isBool := ok && bf.IsBoolFlag()
		if !hasEq && !isBool {
			if i+1 >= len(args) {
				return fmt.Errorf("选项 --%s 缺少参数值", name)
			}
			i++
		}
	}
	return fs.Parse(args)
}
