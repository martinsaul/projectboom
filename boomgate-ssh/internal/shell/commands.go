package shell

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type cmdHandler func(s *Shell, args []string) string

var readOnlyCommands = map[string]cmdHandler{
	"ls":   cmdLs,
	"cat":  cmdCat,
	"head": cmdHead,
	"tail": cmdTail,
	"cd":   cmdCd,
	"pwd":  cmdPwd,
}

var cannedCommands = map[string]cmdHandler{
	"whoami":   func(s *Shell, _ []string) string { return s.Username + "\n" },
	"id":       func(s *Shell, _ []string) string { return fmt.Sprintf("uid=0(root) gid=0(root) groups=0(root)\n") },
	"uname":    cmdUname,
	"hostname": func(s *Shell, _ []string) string { return "alpine\n" },
	"echo":     func(s *Shell, args []string) string { return strings.Join(args, " ") + "\n" },
	"env":      cmdEnv,
	"export":   cmdExport,
	"set":      cmdEnv,
	"ps":       cmdPs,
	"netstat":  cmdNetstat,
	"ss":       cmdNetstat,
	"ifconfig": cmdIfconfig,
	"ip":       cmdIp,
	"w":        cmdW,
	"uptime":   func(s *Shell, _ []string) string { return " 10:24:01 up 47 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n" },
	"free":     func(s *Shell, _ []string) string { return "              total        used        free      shared  buff/cache   available\nMem:         512000      127344      198256        1024      186400      371456\nSwap:             0           0           0\n" },
	"df":       func(s *Shell, _ []string) string { return "Filesystem      1K-blocks    Used Available Use% Mounted on\n/dev/sda1         5120000 1843200   3276800  36% /\ntmpfs              256000       0    256000   0% /dev/shm\n" },
	"date":     func(s *Shell, _ []string) string { return "Thu Apr 24 10:24:01 UTC 2026\n" },
	"which":    cmdWhich,
	"type":     cmdWhich,
	"history":  func(s *Shell, _ []string) string { return "" },
	"clear":    func(s *Shell, _ []string) string { return "\033[2J\033[H" },
}

// allKnownCommands is used by cmdWhich to check if a command exists
// without creating an initialization cycle.
var allKnownCommands map[string]bool

func init() {
	allKnownCommands = make(map[string]bool)
	for k := range readOnlyCommands {
		allKnownCommands[k] = true
	}
	for k := range cannedCommands {
		allKnownCommands[k] = true
	}
	for k := range deniedCommands {
		allKnownCommands[k] = true
	}
}

var deniedCommands = map[string]bool{
	"touch": true, "mkdir": true, "rm": true, "rmdir": true,
	"mv": true, "cp": true, "wget": true, "curl": true,
	"apt": true, "apt-get": true, "apk": true, "yum": true, "dnf": true,
	"chmod": true, "chown": true, "chgrp": true,
	"dd": true, "vi": true, "vim": true, "nano": true,
	"pip": true, "pip3": true, "python": true, "python3": true,
	"gcc": true, "make": true, "git": true,
	"useradd": true, "userdel": true, "passwd": true,
	"mount": true, "umount": true,
	"reboot": true, "shutdown": true, "poweroff": true, "halt": true,
	"kill": true, "killall": true, "pkill": true,
	"crontab": true, "systemctl": true, "service": true,
	"iptables": true, "nft": true,
	"scp": true, "sftp": true, "ssh": true,
}

func isDeniedCommand(cmd string) bool {
	return deniedCommands[cmd]
}

func cmdLs(s *Shell, args []string) string {
	target := s.Cwd
	showHidden := false
	longFormat := false

	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "a") {
				showHidden = true
			}
			if strings.Contains(arg, "l") {
				longFormat = true
			}
			continue
		}
		target = s.ResolvePath(arg)
	}

	realPath := s.RealPath(target)
	entries, err := os.ReadDir(realPath)
	if err != nil {
		return "ls: cannot access '" + target + "': No such file or directory\n"
	}

	var out strings.Builder
	for _, e := range entries {
		name := e.Name()
		if !showHidden && strings.HasPrefix(name, ".") {
			continue
		}
		if longFormat {
			info, _ := e.Info()
			mode := "----------"
			size := int64(0)
			if info != nil {
				mode = info.Mode().String()
				size = info.Size()
			}
			if e.IsDir() {
				out.WriteString(fmt.Sprintf("%s    1 root root %8d Jan  1 00:00 %s\n", mode, size, name))
			} else {
				out.WriteString(fmt.Sprintf("%s    1 root root %8d Jan  1 00:00 %s\n", mode, size, name))
			}
		} else {
			out.WriteString(name + "  ")
		}
	}
	if !longFormat && out.Len() > 0 {
		out.WriteString("\n")
	}
	return out.String()
}

func cmdCat(s *Shell, args []string) string {
	if len(args) == 0 {
		return ""
	}
	var out strings.Builder
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		path := s.ResolvePath(arg)
		realPath := s.RealPath(path)
		data, err := os.ReadFile(realPath)
		if err != nil {
			out.WriteString(fmt.Sprintf("cat: %s: No such file or directory\n", arg))
			continue
		}
		// Cap output to 4KB to avoid dumping huge files
		if len(data) > 4096 {
			data = data[:4096]
		}
		out.Write(data)
	}
	return out.String()
}

func cmdHead(s *Shell, args []string) string {
	if len(args) == 0 {
		return ""
	}
	n := 10
	var files []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		return ""
	}

	var out strings.Builder
	for _, f := range files {
		path := s.ResolvePath(f)
		data, err := os.ReadFile(s.RealPath(path))
		if err != nil {
			out.WriteString(fmt.Sprintf("head: cannot open '%s' for reading: No such file or directory\n", f))
			continue
		}
		lines := strings.SplitN(string(data), "\n", n+1)
		if len(lines) > n {
			lines = lines[:n]
		}
		out.WriteString(strings.Join(lines, "\n") + "\n")
	}
	return out.String()
}

func cmdTail(s *Shell, args []string) string {
	if len(args) == 0 {
		return ""
	}
	n := 10
	var files []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		return ""
	}

	var out strings.Builder
	for _, f := range files {
		path := s.ResolvePath(f)
		data, err := os.ReadFile(s.RealPath(path))
		if err != nil {
			out.WriteString(fmt.Sprintf("tail: cannot open '%s' for reading: No such file or directory\n", f))
			continue
		}
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		start := len(lines) - n
		if start < 0 {
			start = 0
		}
		out.WriteString(strings.Join(lines[start:], "\n") + "\n")
	}
	return out.String()
}

func cmdCd(s *Shell, args []string) string {
	target := "/root"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target = args[0]
	}
	if target == "~" {
		target = "/root"
	}

	resolved := s.ResolvePath(target)
	realPath := s.RealPath(resolved)

	info, err := os.Stat(realPath)
	if err != nil {
		return "sh: cd: " + target + ": No such file or directory\n"
	}
	if !info.IsDir() {
		return "sh: cd: " + target + ": Not a directory\n"
	}

	// Don't allow escaping rootfs
	rel, err := filepath.Rel(s.RootFS, realPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "sh: cd: " + target + ": No such file or directory\n"
	}

	s.Cwd = resolved
	return ""
}

func cmdPwd(s *Shell, _ []string) string {
	return s.Cwd + "\n"
}

func cmdUname(s *Shell, args []string) string {
	if len(args) > 0 && (args[0] == "-a" || args[0] == "--all") {
		return "Linux alpine 6.6.63-0-lts #1-Alpine SMP PREEMPT_DYNAMIC 2024-11-27 x86_64 Linux\n"
	}
	return "Linux\n"
}

func cmdEnv(s *Shell, _ []string) string {
	var out strings.Builder
	for k, v := range s.Env {
		out.WriteString(k + "=" + v + "\n")
	}
	return out.String()
}

func cmdExport(s *Shell, args []string) string {
	for _, arg := range args {
		parts := strings.SplitN(arg, "=", 2)
		if len(parts) == 2 {
			s.Env[parts[0]] = parts[1]
		}
	}
	return ""
}

func cmdPs(s *Shell, _ []string) string {
	return `PID   USER     TIME  COMMAND
    1 root      0:03 /sbin/init
   47 root      0:00 /usr/sbin/sshd -D
  112 root      0:00 /usr/sbin/crond -f
  891 root      0:00 -ash
  892 root      0:00 ps aux
`
}

func cmdNetstat(s *Shell, _ []string) string {
	return `Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN
tcp        0      0 :::22                   :::*                    LISTEN
`
}

func cmdIfconfig(s *Shell, _ []string) string {
	return `eth0      Link encap:Ethernet  HWaddr 02:42:AC:12:00:02
          inet addr:172.18.0.2  Bcast:172.18.255.255  Mask:255.255.0.0
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
          RX packets:14523 errors:0 dropped:0 overruns:0 frame:0
          TX packets:8934 errors:0 dropped:0 overruns:0 carrier:0

lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
          UP LOOPBACK RUNNING  MTU:65536  Metric:1
`
}

func cmdIp(s *Shell, args []string) string {
	if len(args) > 0 && (args[0] == "a" || args[0] == "addr") {
		return `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP
    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0
`
	}
	return "Usage: ip [ OPTIONS ] OBJECT { COMMAND }\n"
}

func cmdW(s *Shell, _ []string) string {
	return fmt.Sprintf(` 10:24:01 up 47 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
%s   pts/0    attacker         10:23    0.00s  0.01s  0.00s w
`, s.Username)
}

func cmdWhich(s *Shell, args []string) string {
	if len(args) == 0 {
		return ""
	}
	cmd := args[0]
	if allKnownCommands[cmd] {
		return "/usr/bin/" + cmd + "\n"
	}
	return cmd + " not found\n"
}
