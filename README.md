# 🌐 Dataplane Router Implementation (IPv4, ARP, ICMP)

## 📌 Project Overview
This project implements the core **dataplane forwarding logic of an IPv4 router** from scratch in C. The router is capable of routing packets between multiple interfaces, resolving MAC addresses dynamically via ARP, optimizing route lookups using a Binary Trie, and handling routing anomalies via ICMP control messages.

---

## 🛠️ Key Features & Architecture

### 1. IPv4 Forwarding Process
When an IPv4 packet arrives on any of the router's interfaces, the forwarding engine executes the following validation and routing pipeline:
1. **Packet Validation:** Verifies the Ethernet frame and IPv4 header integrity.
2. **Checksum Verification:** Calculates and checks the IPv4 header checksum. Corrupted packets are dropped immediately.
3. **TTL Management:** Verifies that $TTL > 1$. If valid, decrements the TTL and recomputes the checksum incrementally/dynamically.
4. **Route Lookup:** Queries the routing table for the best next-hop IP address towards the destination.
5. **L2 Frame Rewriting:** Queries the ARP table for the next-hop MAC address. If found, rewrites the Ethernet source MAC (to the router's outgoing interface MAC) and destination MAC (to the next-hop MAC), then forwards the frame via `send_to_link`.

---

### 2. Efficient Longest Prefix Match (LPM) via Binary Trie
To avoid the severe performance penalty of linear routing table scans ($\mathcal{O}(N)$ complexity, which scales poorly with large routing tables), the lookup mechanism is optimized using a **Binary Trie**.

* **Data Structure:** Each `TrieNode` contains pointers to two children (`0` and `1`).
* **Initialization:** At startup, all routing table entries are inserted into the Trie by traversing the network address bit-by-bit from the most significant bit (bit 31) down to the network mask length.
* **Lookup ($\mathcal{O}(1)$ relative to table size):** For an incoming destination IP, bits are extracted sequentially to descend through the Trie. The last valid route node encountered during the traversal represents the Longest Prefix Match. This reduces the lookup complexity to at most 32 steps ($\mathcal{O}(32)$ constant time).

---

### 3. Dynamic ARP Protocol Implementation
The router dynamically learns network topology and resolves L2 addresses without relying on static ARP tables:
* **Pending Packet Queue:** If a valid route is found but the next-hop MAC address is unknown, the router buffers the packet in a waiting queue (`packet_queue`).
* **ARP Request Generation:** The router broadcasts an `ARP Request` frame (`FF:FF:FF:FF:FF:FF`) querying the network for the MAC address of the next-hop IP.
* **ARP Reply Handling:** Upon receiving an `ARP Reply`, the router caches the new IP-MAC mapping in its local ARP table. It then processes the queue using an auxiliary queue (`temp_queue`), updating and dispatching all buffered packets that were waiting for that specific MAC address.
* **Local ARP Responses:** The router also correctly identifies and answers ARP Requests targeting its own interface IPs.

---

### 4. ICMP Error Handling & Control Messages
To prevent silent packet drops and notify senders of network anomalies, the router generates compliant ICMP control messages:
* **Destination Unreachable (Type 3, Code 0):** Sent to the original source when `get_best_route()` returns `NULL` (no viable path exists).
* **Time Exceeded (Type 11, Code 0):** Sent when a packet arrives with a $TTL \le 1$.
* **Echo Reply (Type 0, Code 0):** Responds to direct `ICMP Echo Request` (ping) packets addressed to any of the router's own interface IPs.

All ICMP messages are built by encapsulating the error codes within a new IPv4 packet sourced from the router interface that received the original packet.

---

## 🚀 How to Build & Run

### Prerequisites
* Linux environment / WSL
* `gcc` and `make`
* Python / Mininet (for topology emulation)

### Compilation
```bash
make build