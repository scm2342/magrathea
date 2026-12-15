package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// confirmNetworkRemoval asks for the name of the network of the server node with the state in stateDir before
// uninstall -server -purge removes it (the state of the last node is the network). A node of server join has no
// network name in node.json: then it asks for the ID of the node. No node.json: no question.
func confirmNetworkRemoval(stateDir string, stdin io.Reader, stderr io.Writer) error {
	var cfg struct {
		NodeID      string `json:"node_id"`
		NetworkName string `json:"network_name"`
	}
	b, err := os.ReadFile(filepath.Join(stateDir, "node.json"))
	if err != nil || json.Unmarshal(b, &cfg) != nil || (cfg.NetworkName == "" && cfg.NodeID == "") {
		return nil
	}
	want := cfg.NetworkName
	if want != "" {
		fmt.Fprintf(stderr, "This removes the network %q: its CA, its devices and its history. Without another node,\n"+
			"no device can renew its certificates after that. Type the name of the network to continue: ", want)
	} else {
		want = cfg.NodeID
		fmt.Fprintf(stderr, "This removes the server node %q with its keys and its copy of the network. On the last node,\n"+
			"it removes the network. Type the ID of the node to continue: ", want)
	}
	line, _ := bufio.NewReader(stdin).ReadString('\n')
	if strings.TrimSpace(line) != want {
		return errors.New("not confirmed; nothing changed (-yes removes it without a question)")
	}
	return nil
}

// uninstallRole refuses the uninstall of the role that this host does not have (S-374): device and node report the
// installed services of a device and of a server node.
func uninstallRole(server, device, node bool) error {
	switch {
	case server && device && !node:
		return errors.New("this host is a device, not a server node: magrathea uninstall (without -server)")
	case !server && node && !device:
		return errors.New("this host is a server node: magrathea uninstall -server")
	}
	return nil
}
