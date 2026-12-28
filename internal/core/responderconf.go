package core

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// ResponderConf holds parsed Responder.conf-style settings. Any flag passed
// explicitly on the command line always overrides the value loaded here -
// main.go applies CLI flags after calling LoadResponderConf.
type ResponderConf struct {
	sections map[string]map[string]string
}

// LoadResponderConf parses an INI file in the same [Section]/Key = Value
// format as upstream Responder's Responder.conf, so existing config files
// can be reused with go-responder. Unknown sections/keys are ignored.
func LoadResponderConf(path string) (*ResponderConf, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	conf := &ResponderConf{sections: map[string]map[string]string{}}
	section := "Responder Core"
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if _, ok := conf.sections[section]; !ok {
				conf.sections[section] = map[string]string{}
			}
			continue
		}
		idx := strings.Index(line, "=")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		// Strip inline comments some Responder.conf lines carry.
		if ci := strings.Index(val, " ;"); ci >= 0 {
			val = strings.TrimSpace(val[:ci])
		}
		if _, ok := conf.sections[section]; !ok {
			conf.sections[section] = map[string]string{}
		}
		conf.sections[section][key] = val
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return conf, nil
}

func (c *ResponderConf) get(section, key string) (string, bool) {
	if c == nil {
		return "", false
	}
	s, ok := c.sections[section]
	if !ok {
		return "", false
	}
	v, ok := s[key]
	return v, ok
}

// Bool returns the boolean value of key in section ("On"/"Off", case
// insensitive, matching Responder.conf), or ok=false if absent/unparseable.
func (c *ResponderConf) Bool(section, key string) (value, ok bool) {
	v, present := c.get(section, key)
	if !present {
		return false, false
	}
	switch strings.ToLower(v) {
	case "on", "true", "1", "yes":
		return true, true
	case "off", "false", "0", "no":
		return false, true
	}
	return false, false
}

// String returns the string value of key in section, or "" if absent.
func (c *ResponderConf) String(section, key string) (value string, ok bool) {
	return c.get(section, key)
}

// Int returns the integer value of key in section, or ok=false if
// absent/unparseable.
func (c *ResponderConf) Int(section, key string) (value int, ok bool) {
	v, present := c.get(section, key)
	if !present {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	return n, true
}

// ApplyToGlobals maps the subset of Responder.conf settings go-responder
// understands onto the matching core/server globals. CLI flags should be
// applied after this call so they take precedence.
func (c *ResponderConf) ApplyToGlobals() {
	if v, ok := c.Bool("Responder Core", "CaptureMultipleCredentials"); ok {
		CaptureMultipleCredentials = v
	}
	if v, ok := c.Bool("Responder Core", "CaptureMultipleHashFromSameHost"); ok {
		CaptureMultipleHashFromSameHost = v
	}
	if v, ok := c.Bool("Responder Core", "AutoIgnoreAfterSuccess"); ok {
		AutoIgnoreAfterSuccess = v
	}
	if v, ok := c.String("Responder Core", "RespondTo"); ok && v != "" {
		ips, nets, ranges := ParseIPFilterList(v)
		RespondToIPs = append(RespondToIPs, ips...)
		RespondToNets = append(RespondToNets, nets...)
		RespondToRanges = append(RespondToRanges, ranges...)
	}
	if v, ok := c.String("Responder Core", "DontRespondTo"); ok && v != "" {
		ips, nets, ranges := ParseIPFilterList(v)
		DontRespondIPs = append(DontRespondIPs, ips...)
		DontRespondNets = append(DontRespondNets, nets...)
		DontRespondRanges = append(DontRespondRanges, ranges...)
	}
	if v, ok := c.String("Responder Core", "RespondToName"); ok && v != "" {
		RespondToNames = append(RespondToNames, ParseNameList(v)...)
	}
	if v, ok := c.String("Responder Core", "DontRespondToName"); ok && v != "" {
		DontRespondNames = append(DontRespondNames, ParseNameList(v)...)
	}
	if v, ok := c.String("Responder Core", "DontRespondToTLD"); ok && v != "" {
		DontRespondToTLDs = append(DontRespondToTLDs, ParseNameList(v)...)
	}
	if v, ok := c.String("Responder Core", "Challenge"); ok && !strings.EqualFold(v, "Random") && v != "" {
		InitSession(v) // InitSession parses a fixed hex challenge, falls back to random
	}
	if v, ok := c.String("Kerberos", "KerberosMode"); ok {
		KerberosForceNTLM = strings.EqualFold(strings.TrimSpace(v), "FORCE_NTLM")
	}
}

// Persistent-DB and credential-dedup behaviour toggles (Responder.conf
// [Responder Core] AutoIgnoreAfterSuccess / CaptureMultipleCredentials /
// CaptureMultipleHashFromSameHost). Honoured by SaveCapture/SaveCleartext
// in logger.go.
var (
	AutoIgnoreAfterSuccess          bool
	CaptureMultipleCredentials      = true
	CaptureMultipleHashFromSameHost = true
)
