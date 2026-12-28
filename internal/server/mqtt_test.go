package server

import (
	"encoding/binary"
	"testing"
)

func mqttStr(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b, uint16(len(s)))
	copy(b[2:], s)
	return b
}

func TestParseMQTTConnect_v311_UserPass(t *testing.T) {
	var body []byte
	body = append(body, mqttStr("MQTT")...)
	body = append(body, 4)     // protocol level 3.1.1
	body = append(body, 0xC2)  // flags: username(0x80)+password(0x40)+cleanSession(0x02)
	body = append(body, 0, 60) // keepalive
	body = append(body, mqttStr("client-01")...)
	body = append(body, mqttStr("alice")...)
	body = append(body, mqttStr("hunter2")...)

	user, pass, ok := ParseMQTTConnect(body)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if user != "alice" || pass != "hunter2" {
		t.Errorf("got user=%q pass=%q", user, pass)
	}
}

func TestParseMQTTConnect_WithWill(t *testing.T) {
	var body []byte
	body = append(body, mqttStr("MQTT")...)
	body = append(body, 4)
	body = append(body, 0xCE) // user+pass+will+willQoS1+cleanSession
	body = append(body, 0, 30)
	body = append(body, mqttStr("client-02")...)
	body = append(body, mqttStr("lwt/topic")...)
	body = append(body, mqttStr("offline")...)
	body = append(body, mqttStr("bob")...)
	body = append(body, mqttStr("s3cret")...)

	user, pass, ok := ParseMQTTConnect(body)
	if !ok || user != "bob" || pass != "s3cret" {
		t.Errorf("got user=%q pass=%q ok=%v", user, pass, ok)
	}
}

func TestParseMQTTConnect_NoCreds(t *testing.T) {
	var body []byte
	body = append(body, mqttStr("MQTT")...)
	body = append(body, 4)
	body = append(body, 0x02) // clean session only, no user/pass
	body = append(body, 0, 60)
	body = append(body, mqttStr("client-03")...)

	_, _, ok := ParseMQTTConnect(body)
	if ok {
		t.Error("expected ok=false when no username/password flags set")
	}
}

func TestParseMQTTConnect_BadProtocolName(t *testing.T) {
	var body []byte
	body = append(body, mqttStr("HTTP")...)
	_, _, ok := ParseMQTTConnect(body)
	if ok {
		t.Error("expected ok=false for non-MQTT protocol name")
	}
}

func TestParseMQTTConnect_MQTT5(t *testing.T) {
	var body []byte
	body = append(body, mqttStr("MQTT")...)
	body = append(body, 5)    // protocol level 5
	body = append(body, 0xC2) // user+pass+cleanStart
	body = append(body, 0, 60)
	body = append(body, 0) // empty CONNECT properties (varint length 0)
	body = append(body, mqttStr("client-v5")...)
	body = append(body, mqttStr("carol")...)
	body = append(body, mqttStr("v5pass")...)

	user, pass, ok := ParseMQTTConnect(body)
	if !ok || user != "carol" || pass != "v5pass" {
		t.Errorf("MQTT5: got user=%q pass=%q ok=%v", user, pass, ok)
	}
}

func TestParseMQTTConnect_Truncated(t *testing.T) {
	_, _, ok := ParseMQTTConnect([]byte{0x00})
	if ok {
		t.Error("expected ok=false for truncated buffer")
	}
}
