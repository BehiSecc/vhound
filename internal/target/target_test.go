package target

import (
	"reflect"
	"testing"
)

func strs(ts []Target) []string {
	var out []string
	for _, t := range ts {
		out = append(out, t.String())
	}
	return out
}

func TestParse(t *testing.T) {
	tests := []struct {
		spec  string
		ports []int
		want  []string
	}{
		{"10.0.0.5", nil, []string{"http://10.0.0.5:80", "https://10.0.0.5:443"}},
		{"10.0.0.5:8443", nil, []string{"https://10.0.0.5:8443"}},
		{"10.0.0.5:8080", nil, []string{"http://10.0.0.5:8080"}},
		{"10.0.0.5", []int{8000, 8443}, []string{"http://10.0.0.5:8000", "https://10.0.0.5:8443"}},
		{"https://10.0.0.5", nil, []string{"https://10.0.0.5:443"}},
		{"http://10.0.0.5:8443/some/path", nil, []string{"http://10.0.0.5:8443"}},
		{"https://Example.COM", nil, []string{"https://example.com:443"}},
		{"https://10.0.0.5", []int{9000}, []string{"https://10.0.0.5:9000"}},
		{"10.0.0.1-3", []int{80}, []string{"http://10.0.0.1:80", "http://10.0.0.2:80", "http://10.0.0.3:80"}},
		{"10.0.0.254-10.0.1.1", []int{80}, []string{"http://10.0.0.254:80", "http://10.0.0.255:80", "http://10.0.1.0:80", "http://10.0.1.1:80"}},
		{"10.0.0.0/30", []int{80}, []string{"http://10.0.0.1:80", "http://10.0.0.2:80"}},
		{"10.0.0.8/31", []int{80}, []string{"http://10.0.0.8:80", "http://10.0.0.9:80"}},
		{"::1", []int{80}, []string{"http://[::1]:80"}},
		{"[::1]:8443", nil, []string{"https://[::1]:8443"}},
		{"my-host.example.com:81", nil, []string{"http://my-host.example.com:81"}},
		{"example.com/", []int{80}, []string{"http://example.com:80"}},
		{"example.com:8443/app", nil, []string{"https://example.com:8443"}},
	}
	for _, tt := range tests {
		got, err := Parse(tt.spec, tt.ports)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.spec, err)
			continue
		}
		if !reflect.DeepEqual(strs(got), tt.want) {
			t.Errorf("Parse(%q) = %v, want %v", tt.spec, strs(got), tt.want)
		}
	}
}

func TestParseExplicitScheme(t *testing.T) {
	a, _ := Parse("https://10.0.0.5", nil)
	b, _ := Parse("10.0.0.5:443", nil)
	if !a[0].Explicit || b[0].Explicit {
		t.Errorf("explicit flags: %v %v", a[0].Explicit, b[0].Explicit)
	}
}

func TestParseErrors(t *testing.T) {
	for _, spec := range []string{"ftp://10.0.0.5", "10.0.0.5:0", "10.0.0.5:99999", "10.0.0.0/8", "10.0.0.9-3", "bad host", "https://"} {
		if _, err := Parse(spec, nil); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", spec)
		}
	}
}

func TestParseAllDedupes(t *testing.T) {
	got, err := ParseAll([]string{"10.0.0.5:80", "http://10.0.0.5", "10.0.0.5"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://10.0.0.5:80", "https://10.0.0.5:443"}
	if !reflect.DeepEqual(strs(got), want) {
		t.Errorf("got %v, want %v", strs(got), want)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("80, 443,8000-8002,80")
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{80, 443, 8000, 8001, 8002}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"", "0", "70000", "90-80", "x"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q) succeeded, want error", bad)
		}
	}
}
