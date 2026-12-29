// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func fakeDetector(
	listProcesses func() ([]Process, error),
	installPaths func() ([]string, error),
	listListeners func() ([]TCPListener, error),
) *Detector {
	return &Detector{
		ListProcesses: listProcesses,
		InstallPaths:  installPaths,
		ListListeners: listListeners,
	}
}

func proc(pid int, name, image string) Process {
	return Process{PID: pid, Name: name, Image: image}
}

func TestDetectRuntimesFindsRunningAndInstalledRuntimes(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) {
			return []Process{
				proc(1234, "ollama.exe", `C:\Users\sam\AppData\Local\Programs\Ollama\ollama.exe`),
				proc(5678, "lmstudio.exe", `C:\Program Files\LM Studio\lmstudio.exe`),
				proc(9999, "chrome.exe", `C:\Program Files\Google\Chrome\chrome.exe`),
			}, nil
		},
		func() ([]string, error) {
			return []string{`C:\Program Files\llama.cpp\llama-server.exe`}, nil
		},
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatalf("DetectRuntimes: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 runtimes, got %d: %+v", len(got), got)
	}
	names := map[string]Runtime{}
	for _, rt := range got {
		names[rt.Name] = rt
	}
	if _, ok := names["ollama"]; !ok || names["ollama"].PID != 1234 {
		t.Errorf("ollama runtime missing or wrong pid: %+v", names["ollama"])
	}
	if _, ok := names["lmstudio"]; !ok || names["lmstudio"].PID != 5678 {
		t.Errorf("lmstudio runtime missing or wrong pid: %+v", names["lmstudio"])
	}
	if _, ok := names["llama-server"]; !ok || names["llama-server"].PID != 0 {
		t.Errorf("llama-server runtime missing or wrong pid: %+v", names["llama-server"])
	}
}

func TestDetectRuntimesCaseInsensitive(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return []Process{proc(7, "OLLAMA.EXE", "")}, nil },
		func() ([]string, error) { return nil, nil },
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "ollama" || got[0].PID != 7 {
		t.Fatalf("unexpected runtime: %+v", got)
	}
}

func TestDetectRuntimesRunningTakesPrecedenceOverInstalled(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return []Process{proc(42, "ollama.exe", "")}, nil },
		func() ([]string, error) { return []string{`C:\Program Files\Ollama\ollama.exe`}, nil },
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PID != 42 || got[0].Image != "" {
		t.Fatalf("expected running instance to supersede install-only entry, got %+v", got)
	}
}

func TestDetectRuntimesInstallOnlyEntryHasNoPID(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return nil, nil },
		func() ([]string, error) { return []string{`C:\Users\sam\AppData\Local\LM Studio\lmstudio.exe`}, nil },
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "lmstudio" || got[0].PID != 0 {
		t.Fatalf("unexpected install-only runtime: %+v", got)
	}
}

func TestDetectRuntimesIgnoresUnknownProcesses(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) {
			return []Process{proc(1, "chrome.exe", ""), proc(2, "python.exe", ""), proc(3, "OllamaHelper.exe", "")}, nil
		},
		func() ([]string, error) { return nil, nil },
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no runtimes, got %+v", got)
	}
}

func TestDetectRuntimesDeduplicatesByName(t *testing.T) {
	procs := make([]Process, 0, 20)
	for i := 0; i < 20; i++ {
		procs = append(procs, proc(1000+i, "ollama.exe", ""))
	}
	d := fakeDetector(
		func() ([]Process, error) { return procs, nil },
		func() ([]string, error) { return nil, nil },
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PID != 1000 || got[0].Name != "ollama" {
		t.Fatalf("expected 1 deduplicated runtime, got %+v", got)
	}
}

func TestDetectRuntimesTruncatesLongImagePaths(t *testing.T) {
	long := `C:\` + strings.Repeat("a", 300) + `\ollama.exe`
	d := fakeDetector(
		func() ([]Process, error) { return []Process{proc(1, "ollama.exe", long)}, nil },
		func() ([]string, error) { return nil, nil },
		func() ([]TCPListener, error) { return nil, nil },
	)
	got, err := d.DetectRuntimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Image) > maxImageBytes {
		t.Fatalf("image path not truncated: %d bytes", len(got[0].Image))
	}
}

func TestDetectRuntimesErrorPropagates(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return nil, errors.New("snapshot failed") },
		nil,
		nil,
	)
	if _, err := d.DetectRuntimes(); err == nil {
		t.Fatal("expected error from ListProcesses")
	}
}

func TestDetectListenersFlagsNonLoopbackAIListeners(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) {
			return []Process{proc(10, "ollama.exe", ""), proc(20, "chrome.exe", "")}, nil
		},
		nil,
		func() ([]TCPListener, error) {
			return []TCPListener{
				{LocalIP: "0.0.0.0", Port: 11434, PID: 10},
				{LocalIP: "127.0.0.1", Port: 11435, PID: 10},
				{LocalIP: "192.168.1.45", Port: 11434, PID: 10},
				{LocalIP: "10.0.0.5", Port: 443, PID: 20},
				{LocalIP: "127.0.0.1", Port: 80, PID: 999},
			}, nil
		},
	)
	all, exposed, err := d.DetectListeners()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 AI listeners (ollama owns 3; chrome and unknown pid ignored), got %d: %+v", len(all), all)
	}
	if len(exposed) != 2 {
		t.Fatalf("expected 2 exposed listeners (loopback excluded), got %d: %+v", len(exposed), exposed)
	}
	exposedKeys := map[string]bool{}
	for _, l := range exposed {
		exposedKeys[l.LocalIP+":"+strconv.Itoa(int(l.Port))] = true
	}
	if !exposedKeys["0.0.0.0:11434"] || !exposedKeys["192.168.1.45:11434"] {
		t.Errorf("unexpected exposed set: %+v", exposed)
	}
	if exposedKeys["127.0.0.1:11435"] {
		t.Errorf("loopback listener must not be exposed: %+v", exposed)
	}
}

func TestDetectListenersIPv6LoopbackNotExposed(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return []Process{proc(10, "ollama.exe", "")}, nil },
		nil,
		func() ([]TCPListener, error) {
			return []TCPListener{
				{LocalIP: "::1", Port: 11434, PID: 10},
				{LocalIP: "2001:db8::1", Port: 11435, PID: 10},
				{LocalIP: "fe80::1", Port: 11436, PID: 10},
			}, nil
		},
	)
	_, exposed, err := d.DetectListeners()
	if err != nil {
		t.Fatal(err)
	}
	if len(exposed) != 2 {
		t.Fatalf("expected ::1 excluded and link-local exposed, got %+v", exposed)
	}
}

func TestDetectListenersCapped(t *testing.T) {
	listeners := make([]TCPListener, 0, 40)
	for i := 0; i < 40; i++ {
		listeners = append(listeners, TCPListener{LocalIP: "10.0.0." + strconv.Itoa(i), Port: uint16(1000 + i), PID: 10})
	}
	d := fakeDetector(
		func() ([]Process, error) { return []Process{proc(10, "ollama.exe", "")}, nil },
		nil,
		func() ([]TCPListener, error) { return listeners, nil },
	)
	_, exposed, err := d.DetectListeners()
	if err != nil {
		t.Fatal(err)
	}
	if len(exposed) != maxExposed {
		t.Fatalf("expected %d exposed, got %d", maxExposed, len(exposed))
	}
}

func TestDetectListenersIgnoresNonAIProcesses(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return []Process{proc(20, "chrome.exe", "")}, nil },
		nil,
		func() ([]TCPListener, error) {
			return []TCPListener{{LocalIP: "0.0.0.0", Port: 443, PID: 20}}, nil
		},
	)
	all, exposed, err := d.DetectListeners()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 0 || len(exposed) != 0 {
		t.Fatalf("expected no AI listeners, got all=%+v exposed=%+v", all, exposed)
	}
}

func TestDetectListenersErrorPropagates(t *testing.T) {
	d := fakeDetector(
		func() ([]Process, error) { return nil, nil },
		nil,
		func() ([]TCPListener, error) { return nil, errors.New("tcp table failed") },
	)
	if _, _, err := d.DetectListeners(); err == nil {
		t.Fatal("expected error from ListListeners")
	}
}

func TestAIProcessNamesMatchesLMStudioCaseInsensitively(t *testing.T) {
	// LM Studio.exe is the Windows binary; lowercasing and stripping .exe
	// yields "lm studio", which must match aiProcessNames regardless of case.
	for _, name := range []string{"LM Studio.exe", "LM STUDIO.EXE", "Lm Studio.Exe"} {
		if got := aiRuntimeName(name); got != "lm studio" {
			t.Errorf("aiRuntimeName(%q) = %q, want %q", name, got, "lm studio")
		}
	}
	// The unrelated lmstudio spelling still resolves to its own entry.
	if got := aiRuntimeName("LMStudio.exe"); got != "lmstudio" {
		t.Errorf("aiRuntimeName(%q) = %q, want %q", "LMStudio.exe", got, "lmstudio")
	}
}

func TestListListenersAcrossFamiliesKeepsIPv4WhenIPv6Fails(t *testing.T) {
	inet := []TCPListener{{LocalIP: "10.0.0.5", Port: 11434, PID: 10}}
	// 2 = AF_INET, 23 = AF_INET6. The IPv6 family fails; IPv4 must still be
	// returned with no error for the failed family.
	listFamily := func(family uint32) ([]TCPListener, error) {
		switch family {
		case 2:
			return inet, nil
		case 23:
			return nil, errors.New("get extended tcp table failed")
		default:
			return nil, errors.New("unknown address family")
		}
	}
	got, err := listListenersAcrossFamilies([]uint32{2, 23}, listFamily)
	if err != nil {
		t.Fatalf("expected no error when one family fails, got %v", err)
	}
	if len(got) != 1 || got[0].LocalIP != "10.0.0.5" || got[0].Port != 11434 {
		t.Fatalf("expected IPv4 listeners to be returned, got %+v", got)
	}
}

func TestListListenersAcrossFamiliesAllFamiliesFail(t *testing.T) {
	listFamily := func(family uint32) ([]TCPListener, error) {
		return nil, errors.New("get extended tcp table failed")
	}
	got, err := listListenersAcrossFamilies([]uint32{2, 23}, listFamily)
	if err != nil {
		t.Fatalf("expected no error when all families fail, got %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no listeners, got %+v", got)
	}
}
