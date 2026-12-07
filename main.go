package main

import (
	"log"
	"net"
	"os"
	"os/exec"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

func setupFirewall(port string) {
	rules := [][]string{
		{"-A", "INPUT", "-p", "tcp", "--dport", port, "-j", "DROP"},
		{"-A", "INPUT", "-p", "tcp", "--sport", port, "-j", "DROP"},
	}

	for _, args := range rules {
		if err := exec.Command("iptables", args...).Run(); err != nil {
			log.Fatalf("failed to apply iptables rule %v: %v", args, err)
		}
	}
}

func main() {
	setupFirewall("9001")

	//hardcode the IP and MAC addresses of the server, client, and proxy for packet manipulation
	var serverIP = net.ParseIP("172.28.0.4")
	var clientIP = net.ParseIP("172.28.0.2")
	var proxyIP = net.ParseIP("172.28.0.3")
	var serverMAC, _ = net.ParseMAC("02:42:ac:11:00:04")
	var clientMAC, _ = net.ParseMAC("02:42:ac:11:00:02")
	var proxyMAC, _ = net.ParseMAC("02:42:ac:11:00:03")

	//set up pcap handle to capture packets on the specified interface
	handle, err := pcap.OpenLive("eth0", 1600, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}
	// Ensure the handle is closed when the program exits
	defer handle.Close()

	// Set a BPF filter to capture only TCP packets on port 9001 from specific source MAC addresses
	//this way the code only has to deal with relevent packets
	//i will want to sort through the 2 types later when the server sends back through the proxy
	if err := handle.SetBPFFilter("tcp port 9001 and (ether src  02:42:ac:11:00:02 or ether src 02:42:ac:11:00:04)"); err != nil {
		log.Fatal(err)
	}

	//create a pcap file to write the captured packets to
	f, err := os.Create("packets/capture.pcap")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	//Initialize a pcapgo writer and write the 24-byte global file header
	writer := pcapgo.NewWriter(f)
	if err := writer.WriteFileHeader(1600, handle.LinkType()); err != nil {
		log.Fatal(err)
	}
	_ = f.Sync()

	//create a channel of all incoming packets, and decode them with the ether decoder and start processing them
	packerSource := gopacket.NewPacketSource(handle, handle.LinkType())

	//on each packet in the channel, save it, decode, and edit it as needed
	for packet := range packerSource.Packets() {
		//write the packet to the pcap file
		if err := writer.WritePacket(packet.Metadata().CaptureInfo, packet.Data()); err != nil {
			log.Fatal(err)
		}

		//decode the packet by peeling away layers
		ethLayer := packet.Layer(layers.LayerTypeEthernet)
		ipLayer := packet.Layer(layers.LayerTypeIPv4)
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		//make sure each layer is not nil before trying to access it
		if ethLayer != nil && ipLayer != nil && tcpLayer != nil {
			eth, _ := ethLayer.(*layers.Ethernet)
			ip, _ := ipLayer.(*layers.IPv4)
			tcp, _ := tcpLayer.(*layers.TCP)

			// set the source MACaddress to the proxy's MAC address for all packets
			eth.SrcMAC = proxyMAC

			//check where ip comes from
			if ip.SrcIP.Equal(clientIP) {
				//if the packet is from the client, set the destination addresses to the server's addresses
				eth.DstMAC = serverMAC
				ip.DstIP = serverIP

			} else if ip.SrcIP.Equal(serverIP) {
				//if the packet is from the server, set the destination addresses to the client's addresses
				eth.DstMAC = clientMAC
				ip.DstIP = clientIP
			}

			// set the source IP address to the proxy's IP address for all packets
			ip.SrcIP = proxyIP

			//set new ip for checksum
			tcp.SetNetworkLayerForChecksum(ip)

			//serialization
			//create a buffer
			buf := gopacket.NewSerializeBuffer()
			opt := gopacket.SerializeOptions{
				FixLengths:       true,
				ComputeChecksums: true,
			}

			// Build the list of layers to serialize
			layersToSerialize := []gopacket.SerializableLayer{eth, ip, tcp}

			// Only append the payload if the packet actually carries application data
			if app := packet.ApplicationLayer(); app != nil {
				layersToSerialize = append(layersToSerialize, gopacket.Payload(app.Payload()))
			}

			err := gopacket.SerializeLayers(buf, opt, layersToSerialize...)
			if err != nil {
				log.Fatal(err)
			}

			if err := handle.WritePacketData(buf.Bytes()); err != nil {
				log.Fatal(err)
			}

		} else {
			log.Println("Packet does not contain Ethernet or IPv4 or TCP layer")
		}

	}
}
