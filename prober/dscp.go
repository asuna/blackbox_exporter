// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prober

import (
	"fmt"
	"net"
	"strings"
	"syscall"
)

func dscpControl(dscp int) func(network, address string, c syscall.RawConn) error {
	if dscp == 0 {
		return nil
	}

	tos := dscp << 2

	return func(network, address string, c syscall.RawConn) error {
		opt, proto := dscpSockopt(network)
		if opt == 0 {
			return nil
		}

		var setErr error
		if err := c.Control(func(fd uintptr) {
			if err := setDSCPSocketOption(fd, proto, opt, tos); err != nil {
				setErr = fmt.Errorf("set DSCP socket option for %s/%s: %w", network, address, err)
			}
		}); err != nil {
			return fmt.Errorf("control socket for DSCP on %s/%s: %w", network, address, err)
		}
		if setErr != nil {
			return setErr
		}

		return nil
	}
}

func setDSCPConn(conn net.Conn, dscp int) error {
	if dscp == 0 {
		return nil
	}

	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil
	}

	network := connNetwork(conn)
	opt, proto := dscpSockopt(network)
	if opt == 0 {
		return nil
	}

	raw, err := sc.SyscallConn()
	if err != nil {
		return fmt.Errorf("get syscall connection for DSCP on %s: %w", network, err)
	}

	tos := dscp << 2
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		if err := setDSCPSocketOption(fd, proto, opt, tos); err != nil {
			setErr = fmt.Errorf("set DSCP socket option for %s: %w", network, err)
		}
	}); err != nil {
		return fmt.Errorf("control socket for DSCP on %s: %w", network, err)
	}
	if setErr != nil {
		return setErr
	}

	return nil
}

func setDSCPPacketConn(conn net.PacketConn, dscp int, network string) error {
	if dscp == 0 {
		return nil
	}

	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil
	}

	opt, proto := dscpSockopt(network)
	if opt == 0 {
		return nil
	}

	raw, err := sc.SyscallConn()
	if err != nil {
		return fmt.Errorf("get syscall connection for DSCP on %s: %w", network, err)
	}

	tos := dscp << 2
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		if err := setDSCPSocketOption(fd, proto, opt, tos); err != nil {
			setErr = fmt.Errorf("set DSCP socket option for %s: %w", network, err)
		}
	}); err != nil {
		return fmt.Errorf("control socket for DSCP on %s: %w", network, err)
	}
	if setErr != nil {
		return setErr
	}

	return nil
}

func dscpSockopt(network string) (opt int, proto int) {
	if strings.Contains(network, "4") {
		return syscall.IP_TOS, syscall.IPPROTO_IP
	}
	if strings.Contains(network, "6") {
		return ipv6TrafficClass(), syscall.IPPROTO_IPV6
	}

	return 0, 0
}

func connNetwork(conn net.Conn) string {
	if addr := conn.LocalAddr(); addr != nil {
		if network := addrFamily(addr.String()); network != "" {
			return network
		}
	}
	if addr := conn.RemoteAddr(); addr != nil {
		if network := addrFamily(addr.String()); network != "" {
			return network
		}
	}

	return ""
}

func addrFamily(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	if ip.To4() != nil {
		return "tcp4"
	}

	return "tcp6"
}
