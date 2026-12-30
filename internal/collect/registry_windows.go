//go:build windows

package collect

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kut1nashi/bootdiff/internal/model"
)

var (
	advapi32             = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW    = advapi32.NewProc("RegOpenKeyExW")
	procRegCloseKey      = advapi32.NewProc("RegCloseKey")
	procRegEnumValueW    = advapi32.NewProc("RegEnumValueW")
	procRegEnumKeyExW    = advapi32.NewProc("RegEnumKeyExW")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
)

const (
	hkeyCurrentUser  = uintptr(0x80000001)
	hkeyLocalMachine = uintptr(0x80000002)

	keyRead        = 0x20019
	keyWow64_64Key = 0x0100

	errSuccess      = 0
	errFileNotFound = 2
	errAccessDenied = 5
	errMoreData     = 234
	errNoMoreItems  = 259

	regSZ       = 1
	regExpandSZ = 2
	regDWord    = 4
	regMultiSZ  = 7
)

type regKeySpec struct {
	hive     uintptr
	hiveName string
	subKey   string
}

var runKeySpecs = []regKeySpec{
	{hkeyCurrentUser, "HKCU", `Software\Microsoft\Windows\CurrentVersion\Run`},
	{hkeyCurrentUser, "HKCU", `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
	{hkeyLocalMachine, "HKLM", `Software\Microsoft\Windows\CurrentVersion\Run`},
	{hkeyLocalMachine, "HKLM", `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
	{hkeyLocalMachine, "HKLM", `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
	{hkeyLocalMachine, "HKLM", `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`},
}

// Collect gathers Windows persistence entries strictly read-only.
func Collect(opts Options) (*Result, error) {
	cats := EffectiveCategories(opts)
	res := &Result{Categories: cats}

	for _, c := range cats {
		switch c {
		case CategoryRun:
			entries, warnings := collectRunKeys()
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		case CategoryWinlogon:
			entries, warnings := collectWinlogon()
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		case CategoryIFEO:
			entries, warnings := collectIFEO()
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		case CategoryStartup:
			entries, warnings := collectStartupFolders()
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		case CategoryServices:
			entries, warnings := collectAutoServices(opts.AllServices, opts.SkipMicrosoftServices)
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		case CategoryTasks:
			entries, warnings := collectScheduledTasks(opts.IncludeMicrosoftTasks)
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		case CategoryProfiles:
			entries, warnings := collectPowerShellProfiles()
			res.Entries = append(res.Entries, entries...)
			res.Warnings = append(res.Warnings, warnings...)
		}
	}

	SortEntries(res.Entries)
	return res, nil
}

func regOpenRead(hive uintptr, subKey string) (uintptr, uintptr) {
	subKeyPtr, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return 0, errFileNotFound
	}
	var handle uintptr
	ret, _, _ := procRegOpenKeyExW.Call(
		hive,
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		uintptr(keyRead|keyWow64_64Key),
		uintptr(unsafe.Pointer(&handle)),
	)
	runtime.KeepAlive(subKeyPtr)
	runtime.KeepAlive(&handle)
	return handle, ret
}

func regClose(handle uintptr) {
	if handle != 0 {
		procRegCloseKey.Call(handle)
	}
}

func regQueryValue(handle uintptr, name string) (valType uint32, data []byte, rc uintptr) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, nil, errFileNotFound
	}
	defer runtime.KeepAlive(namePtr)

	var typ uint32
	var size uint32
	ret, _, _ := procRegQueryValueExW.Call(
		handle,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	runtime.KeepAlive(&typ)
	runtime.KeepAlive(&size)
	if ret != errSuccess {
		return typ, nil, ret
	}
	if size == 0 {
		return typ, nil, errSuccess
	}

	// Retry if the value grows between the size query and the read call.
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		bufSize := size
		ret, _, _ = procRegQueryValueExW.Call(
			handle,
			uintptr(unsafe.Pointer(namePtr)),
			0,
			uintptr(unsafe.Pointer(&typ)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&bufSize)),
		)
		runtime.KeepAlive(&typ)
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&bufSize)
		if ret == errSuccess {
			return typ, buf[:bufSize], errSuccess
		}
		if ret != errMoreData {
			return typ, nil, ret
		}
		if bufSize > size {
			size = bufSize
		} else {
			size *= 2
		}
	}
	return typ, nil, errMoreData
}

func regQueryString(handle uintptr, name string) (string, uintptr) {
	typ, data, rc := regQueryValue(handle, name)
	if rc != errSuccess {
		return "", rc
	}
	if typ != regSZ && typ != regExpandSZ && typ != regMultiSZ {
		return "", errSuccess
	}
	return decodeRegString(typ, data), errSuccess
}

func regQueryDWord(handle uintptr, name string) (uint32, uintptr) {
	typ, data, rc := regQueryValue(handle, name)
	if rc != errSuccess {
		return 0, rc
	}
	if typ != regDWord || len(data) < 4 {
		return 0, errMoreData
	}
	return binary.LittleEndian.Uint32(data[:4]), errSuccess
}

func decodeRegString(typ uint32, data []byte) string {
	if len(data) < 2 {
		return ""
	}
	n := len(data) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(data[i*2 : i*2+2])
	}
	if typ == regMultiSZ {
		var parts []string
		start := 0
		for i, v := range u16 {
			if v == 0 {
				if i > start {
					parts = append(parts, syscall.UTF16ToString(u16[start:i]))
				}
				start = i + 1
			}
		}
		return strings.Join(parts, "; ")
	}
	return syscall.UTF16ToString(u16)
}

func regEnumValues(handle uintptr) ([]struct {
	Name string
	Type uint32
	Data []byte
}, error) {
	var out []struct {
		Name string
		Type uint32
		Data []byte
	}
	nameCap := uint32(512)
	dataCap := uint32(4096)

	retries := 0
	for idx := uint32(0); ; idx++ {
		nameBuf := make([]uint16, nameCap)
		dataBuf := make([]byte, dataCap)
		nameLen := nameCap
		dataLen := dataCap
		var typ uint32

		ret, _, _ := procRegEnumValueW.Call(
			handle,
			uintptr(idx),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0,
			uintptr(unsafe.Pointer(&typ)),
			uintptr(unsafe.Pointer(&dataBuf[0])),
			uintptr(unsafe.Pointer(&dataLen)),
		)
		runtime.KeepAlive(nameBuf)
		runtime.KeepAlive(&nameLen)
		runtime.KeepAlive(&typ)
		runtime.KeepAlive(dataBuf)
		runtime.KeepAlive(&dataLen)

		if ret == errNoMoreItems {
			break
		}
		if ret == errMoreData {
			retries++
			if retries > 8 {
				return out, fmt.Errorf("RegEnumValueW exceeded retry limit at index %d", idx)
			}
			if nameLen >= nameCap {
				nameCap = nameLen + 128
			}
			if dataLen > dataCap {
				dataCap = dataLen + 1024
			} else {
				dataCap *= 2
			}
			idx--
			continue
		}
		retries = 0
		if ret != errSuccess {
			return out, fmt.Errorf("RegEnumValueW error %d at index %d", ret, idx)
		}

		name := syscall.UTF16ToString(nameBuf[:nameLen])
		copied := make([]byte, dataLen)
		copy(copied, dataBuf[:dataLen])
		out = append(out, struct {
			Name string
			Type uint32
			Data []byte
		}{Name: name, Type: typ, Data: copied})
	}
	return out, nil
}

func regEnumSubKeys(handle uintptr) ([]string, error) {
	var names []string
	buf := make([]uint16, 512)
	retries := 0
	for idx := uint32(0); ; idx++ {
		nameLen := uint32(len(buf))
		ret, _, _ := procRegEnumKeyExW.Call(
			handle,
			uintptr(idx),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0,
			0,
			0,
			0,
		)
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&nameLen)

		if ret == errNoMoreItems {
			break
		}
		if ret == errMoreData {
			retries++
			if retries > 8 {
				return names, fmt.Errorf("RegEnumKeyExW exceeded retry limit at index %d", idx)
			}
			buf = make([]uint16, nameLen+128)
			idx--
			continue
		}
		retries = 0
		if ret != errSuccess {
			return names, fmt.Errorf("RegEnumKeyExW error %d at index %d", ret, idx)
		}
		names = append(names, syscall.UTF16ToString(buf[:nameLen]))
	}
	return names, nil
}

func collectRunKeys() ([]model.Entry, []string) {
	var entries []model.Entry
	var warnings []string
	for _, spec := range runKeySpecs {
		loc := spec.hiveName + `\` + spec.subKey
		h, rc := regOpenRead(spec.hive, spec.subKey)
		if rc == errFileNotFound {
			continue
		}
		if rc != errSuccess {
			warnings = append(warnings, fmt.Sprintf("run: cannot open %s (winerr %d)", loc, rc))
			continue
		}
		vals, err := regEnumValues(h)
		regClose(h)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("run: %s: %v", loc, err))
		}
		for _, v := range vals {
			if v.Type != regSZ && v.Type != regExpandSZ {
				continue
			}
			cmd := strings.TrimSpace(decodeRegString(v.Type, v.Data))
			if cmd == "" {
				continue
			}
			entries = append(entries, model.Entry{
				Category: CategoryRun,
				Location: loc,
				Name:     v.Name,
				Command:  cmd,
				Enabled:  true,
			})
		}
	}
	return entries, warnings
}

func collectWinlogon() ([]model.Entry, []string) {
	const subKey = `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
	const loc = `HKLM\` + subKey
	h, rc := regOpenRead(hkeyLocalMachine, subKey)
	if rc != errSuccess {
		return nil, []string{fmt.Sprintf("winlogon: cannot open %s (winerr %d)", loc, rc)}
	}
	defer regClose(h)

	var entries []model.Entry
	var warnings []string
	for _, valName := range []string{"Shell", "Userinit"} {
		val, rc := regQueryString(h, valName)
		if rc != errSuccess {
			if rc != errFileNotFound {
				warnings = append(warnings, fmt.Sprintf("winlogon: cannot read %s\\%s (winerr %d)", loc, valName, rc))
			}
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		entries = append(entries, model.Entry{
			Category: CategoryWinlogon,
			Location: loc,
			Name:     valName,
			Command:  val,
			Enabled:  true,
		})
	}
	return entries, warnings
}

func collectIFEO() ([]model.Entry, []string) {
	const baseSubKey = `Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	const baseLoc = `HKLM\` + baseSubKey
	h, rc := regOpenRead(hkeyLocalMachine, baseSubKey)
	if rc == errFileNotFound {
		return nil, nil
	}
	if rc != errSuccess {
		return nil, []string{fmt.Sprintf("ifeo: cannot open %s (winerr %d)", baseLoc, rc)}
	}
	subKeys, err := regEnumSubKeys(h)
	regClose(h)

	var warnings []string
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("ifeo: %v", err))
	}

	var entries []model.Entry
	var failedCount int
	var firstFailed string
	for _, sk := range subKeys {
		fullSub := baseSubKey + `\` + sk
		sh, src := regOpenRead(hkeyLocalMachine, fullSub)
		if src != errSuccess {
			if src != errFileNotFound {
				failedCount++
				if firstFailed == "" {
					firstFailed = fmt.Sprintf("%s (winerr %d)", sk, src)
				}
			}
			continue
		}
		dbg, drc := regQueryString(sh, "Debugger")
		regClose(sh)
		if drc != errSuccess {
			if drc != errFileNotFound {
				failedCount++
				if firstFailed == "" {
					firstFailed = fmt.Sprintf("%s\\Debugger (winerr %d)", sk, drc)
				}
			}
			continue
		}
		dbg = strings.TrimSpace(dbg)
		if dbg == "" {
			continue
		}
		entries = append(entries, model.Entry{
			Category: CategoryIFEO,
			Location: baseLoc + `\` + sk,
			Name:     sk,
			Command:  dbg,
			Enabled:  true,
		})
	}
	if failedCount > 0 {
		warnings = append(warnings, fmt.Sprintf("ifeo: failed to read %d subkey(s)/value(s) (first: %s)", failedCount, firstFailed))
	}
	return entries, warnings
}

func collectAutoServices(allServices, skipMicrosoft bool) ([]model.Entry, []string) {
	const baseSubKey = `SYSTEM\CurrentControlSet\Services`
	const baseLoc = `HKLM\` + baseSubKey
	h, rc := regOpenRead(hkeyLocalMachine, baseSubKey)
	if rc != errSuccess {
		return nil, []string{fmt.Sprintf("services: cannot open %s (winerr %d)", baseLoc, rc)}
	}
	subKeys, err := regEnumSubKeys(h)
	regClose(h)

	var warnings []string
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("services: %v", err))
	}

	sysRoot := strings.ToLower(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `c:\windows`
	}

	var entries []model.Entry
	var failedCount int
	var firstFailed string
	for _, sk := range subKeys {
		fullSub := baseSubKey + `\` + sk
		sh, src := regOpenRead(hkeyLocalMachine, fullSub)
		if src != errSuccess {
			if src != errFileNotFound {
				failedCount++
				if firstFailed == "" {
					firstFailed = fmt.Sprintf("%s (winerr %d)", sk, src)
				}
			}
			continue
		}
		start, srcStart := regQueryDWord(sh, "Start")
		if srcStart != errSuccess {
			regClose(sh)
			if srcStart != errFileNotFound {
				failedCount++
				if firstFailed == "" {
					firstFailed = fmt.Sprintf("%s\\Start (winerr %d)", sk, srcStart)
				}
			}
			continue
		}
		if start != 2 {
			regClose(sh)
			continue
		}
		svcType, _ := regQueryDWord(sh, "Type")
		// By default include only Win32 services (0x10 own process, 0x20 share process), skipping pure drivers.
		if !allServices && (svcType&0x30) == 0 {
			regClose(sh)
			continue
		}
		imgPath, srcImg := regQueryString(sh, "ImagePath")
		displayName, _ := regQueryString(sh, "DisplayName")
		regClose(sh)

		if srcImg != errSuccess && srcImg != errFileNotFound {
			failedCount++
			if firstFailed == "" {
				firstFailed = fmt.Sprintf("%s\\ImagePath (winerr %d)", sk, srcImg)
			}
			continue
		}
		imgPath = strings.TrimSpace(imgPath)
		if imgPath == "" {
			continue
		}

		if skipMicrosoft {
			expanded := strings.ToLower(ExpandEnv(imgPath))
			trimmed := strings.Trim(expanded, `"`)
			if strings.HasPrefix(trimmed, sysRoot+`\`) {
				continue
			}
		}

		entries = append(entries, model.Entry{
			Category:    CategoryServices,
			Location:    baseLoc,
			Name:        sk,
			Command:     imgPath,
			DisplayName: strings.TrimSpace(displayName),
			ServiceType: svcType,
			Enabled:     true,
		})
	}
	if failedCount > 0 {
		warnings = append(warnings, fmt.Sprintf("services: failed to read %d subkey(s)/value(s) (first: %s)", failedCount, firstFailed))
	}
	return entries, warnings
}
