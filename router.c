#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ETHERTYPE_IP 0x0800
#define ETHERTYPE_ARP 0x0806

typedef struct trie_node {
	struct trie_node *child[2];
	struct route_table_entry *route_entry;
} TrieNode;

typedef struct packet {
	char *data;
	size_t len;
	int interface;
	uint32_t next_hop;
} TPacket;

int mask_length(uint32_t mask) {
	int length = 0;
	while (mask & 0x80000000) {
		length ++;
		mask <<= 1;
	}
	return length;
}

void insert_route(TrieNode *root, struct route_table_entry *entry) {
	TrieNode *current = root;
	u_int32_t ip_addr = ntohl(entry->prefix);
	u_int32_t mask = ntohl(entry->mask);

	for (int i = 31; i >= 32 - mask_length(mask); i--) {
		int bit = (ip_addr >> i) & 1;
		if (current->child[bit] == NULL)
			current->child[bit] = calloc(1, sizeof(TrieNode));
		current = current->child[bit];
	}
	current->route_entry = entry;
}

struct route_table_entry *get_best_route(TrieNode *root, uint32_t dest_ip) {
	TrieNode *current = root;
	struct route_table_entry *best_route = NULL;
	uint32_t ip_addr = ntohl(dest_ip);
	for (int i = 31; i >= 0; i--) {
		int bit = (ip_addr >> i) & 1;

		if (current->child[bit] == NULL)
			break;
		current = current->child[bit];
		if (current->route_entry != NULL)
			best_route = current->route_entry;
	}
	return best_route;
}

struct arp_table_entry *get_arp_entry(uint32_t ip, int arp_table_len, struct arp_table_entry *arp_table) {
	for (int i = 0; i < arp_table_len; i++) {
		if (arp_table[i].ip == ip) {
			return &arp_table[i];
		}
	}
	return NULL;
}

void time_exceeded(char *buf, size_t len, int interface) {
	struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
	struct ip_hdr *ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));

	char new_buf[MAX_PACKET_LEN];
	struct ether_hdr *new_eth_hdr = (struct ether_hdr *) new_buf;
	struct ip_hdr *new_ip_hdr = (struct ip_hdr *) (new_buf + sizeof(struct ether_hdr));
	struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

	memcpy(new_eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
	get_interface_mac(interface, new_eth_hdr->ethr_shost);
	new_eth_hdr->ethr_type = htons(ETHERTYPE_IP);

	new_ip_hdr->ver = 4;
	new_ip_hdr->ihl = 5;
	new_ip_hdr->tos = 0;
	new_ip_hdr->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
	new_ip_hdr->id = htons(4);
	new_ip_hdr->frag = 0;
	new_ip_hdr->ttl = 64;
	new_ip_hdr->proto = 1; //ICMP
	new_ip_hdr->source_addr = inet_addr(get_interface_ip(interface)); //adresa sursa devine adresa destinatiei
	new_ip_hdr->dest_addr = ip_hdr->source_addr; //adresa destinatie devine adresa sursa
	new_ip_hdr->checksum = 0;
	new_ip_hdr->checksum = htons(checksum((uint16_t *)new_ip_hdr, sizeof(struct ip_hdr)));

	icmp_hdr->mtype = 11; //time exceeded
	icmp_hdr->mcode = 0; //ttl exceeded
	icmp_hdr->check = 0;
	icmp_hdr->un_t.echo_t.id = 0;
	icmp_hdr->un_t.echo_t.seq = 0;
	icmp_hdr->check = 0;

	memcpy(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr), ip_hdr,sizeof(struct ip_hdr) + 8);

	icmp_hdr->check = htons(checksum((uint16_t *)icmp_hdr, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8));

	send_to_link(sizeof(struct ether_hdr) + ntohs(new_ip_hdr->tot_len), new_buf, interface);
}

void destination_unreachable(char *buf, size_t len, int interface) {
	struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
	struct ip_hdr *ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));

	char new_buf[MAX_PACKET_LEN];
	struct ether_hdr *new_eth_hdr = (struct ether_hdr *) new_buf;
	struct ip_hdr *new_ip_hdr = (struct ip_hdr *) (new_buf + sizeof(struct ether_hdr));
	struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

	memcpy(new_eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
	get_interface_mac(interface, new_eth_hdr->ethr_shost);
	new_eth_hdr->ethr_type = htons(ETHERTYPE_IP);

	new_ip_hdr->ver = 4;
	new_ip_hdr->ihl = 5;
	new_ip_hdr->tos = 0;
	new_ip_hdr->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
	new_ip_hdr->id = htons(4);
	new_ip_hdr->frag = 0;
	new_ip_hdr->ttl = 64;
	new_ip_hdr->proto = 1; //ICMP
	new_ip_hdr->source_addr = inet_addr(get_interface_ip(interface)); //adresa sursa devine adresa destinatie
	new_ip_hdr->dest_addr = ip_hdr->source_addr; //adresa destinatie devine sursa
	new_ip_hdr->checksum = 0;
	new_ip_hdr->checksum = htons(checksum((uint16_t *)new_ip_hdr, sizeof(struct ip_hdr)));

	icmp_hdr->mtype = 3; //destination unreachable
	icmp_hdr->mcode = 0; //ttl exceeded
	icmp_hdr->check = 0;
	icmp_hdr->un_t.echo_t.id = 0;
	icmp_hdr->un_t.echo_t.seq = 0;
	icmp_hdr->check = 0;

	memcpy(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr), ip_hdr,sizeof(struct ip_hdr) + 8);

	icmp_hdr->check = htons(checksum((uint16_t *)icmp_hdr, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8));

	send_to_link(sizeof(struct ether_hdr) + ntohs(new_ip_hdr->tot_len), new_buf, interface);
}

void echo_request(char *buf, size_t len, int interface) {
	struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
	struct ip_hdr *ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));
	struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

	memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
	get_interface_mac(interface, eth_hdr->ethr_shost);
	uint32_t old_source = ip_hdr->source_addr;
	ip_hdr->source_addr = inet_addr(get_interface_ip(interface));
	ip_hdr->dest_addr = old_source;
	ip_hdr->ttl = 64;
	ip_hdr->checksum = 0;
	ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));
	icmp_hdr->mtype = 0; //echo reply
	icmp_hdr->mcode = 0;
	icmp_hdr->check = 0;
	size_t icmp_len = len - sizeof(struct ether_hdr) - sizeof(struct ip_hdr);
	icmp_hdr->check = htons(checksum((uint16_t *)icmp_hdr, icmp_len));
	send_to_link(len, buf, interface);
}

int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);

	struct route_table_entry *route_table = malloc(sizeof(struct route_table_entry) * 100000); 
	int route_table_len = read_rtable(argv[1], route_table);

	struct arp_table_entry *arp_table = malloc(sizeof(struct arp_table_entry) * 100000);
	// int arp_table_len = parse_arp_table("arp_table.txt", arp_table); pentru testele ce folosesc tabela statica de ARP
	int arp_table_len = 0; // pt celelalte teste se initializeaza cu 0 si se adauga intrari pe masura ce primim ARP reply uri

	struct ether_hdr *eth_hdr;
	struct ip_hdr *ip_hdr;

	queue packet_queue = create_queue();

	TrieNode *trie = malloc(sizeof(TrieNode));
	trie->child[0] = NULL;
	trie->child[1] = NULL;
	trie->route_entry = NULL;

	for (int i = 0; i < route_table_len; i++)
		insert_route(trie, &route_table[i]);

	while (1) {

		int interface;
		size_t len;

		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		eth_hdr = (struct ether_hdr *) buf;
		ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));

		if (ntohs(eth_hdr->ethr_type) == ETHERTYPE_IP) {

			uint16_t old_checksum = ntohs(ip_hdr->checksum);
			ip_hdr->checksum = 0;
			uint16_t new_checksum = checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr));
			if (old_checksum != new_checksum) //pachetul este corupt si ii dam drop
			 	continue;
			if (ip_hdr->ttl <= 1) { 
				time_exceeded(buf, len, interface);
				continue;
			}
			
			if (ip_hdr->proto == 1 && ip_hdr->dest_addr == inet_addr(get_interface_ip(interface))) { //daca e un pachet ICMP destinat routerului
				struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
				if (icmp_hdr->mtype == 8) //echo request
					echo_request(buf, len, interface);
				continue;
			}

			ip_hdr->ttl -= 1; //decrementam TTL
			ip_hdr->checksum = 0;
			ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr))); //recalculam checksumul dupa modificarea TTL-ului

			struct route_table_entry *best_route = get_best_route(trie, ip_hdr->dest_addr);

			if (best_route == NULL){ // icmp unreachable nu avem ruta catre destinatie
				destination_unreachable(buf, len, interface);
				continue;
			}

			uint32_t target_ip;
			
			if (best_route->next_hop == 0) { //daca next_hop e 0 inseamna ca destinatia e in reteaua direct conectata => target_ip devine adresa destinatiei
				target_ip = ip_hdr->dest_addr;
				} else {
				target_ip = best_route->next_hop;
			}

			struct arp_table_entry *arp_entry = get_arp_entry(target_ip, arp_table_len, arp_table);

			if (arp_entry == NULL) {
				
				TPacket *packet = malloc(sizeof(TPacket));
				packet->data = malloc(len);
				memcpy(packet->data, buf, len);
				packet->len = len;
				packet->interface = best_route->interface;
				packet->next_hop = target_ip;
				queue_enq(packet_queue, packet);

				char new_buf[MAX_PACKET_LEN];
				struct ether_hdr *new_eth_hdr = (struct ether_hdr *) new_buf;
				struct arp_hdr *new_arp_hdr = (struct arp_hdr *) (new_buf + sizeof(struct ether_hdr));

				get_interface_mac(best_route->interface, new_eth_hdr->ethr_shost);
				new_eth_hdr->ethr_type = htons(ETHERTYPE_ARP);
				memset(new_eth_hdr->ethr_dhost, 0xFF, 6);
				new_arp_hdr->hw_type = htons(1); //ethernet
				new_arp_hdr->proto_type = htons(ETHERTYPE_IP);
				new_arp_hdr->hw_len = 6;
				new_arp_hdr->proto_len = 4;
				new_arp_hdr->opcode = htons(1); //ARP request

				memcpy(new_arp_hdr->shwa, new_eth_hdr->ethr_shost, 6);
				new_arp_hdr->sprotoa = inet_addr(get_interface_ip(best_route->interface));

				memset(new_arp_hdr->thwa, 0, 6);
				new_arp_hdr->tprotoa = target_ip;

				send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), new_buf, best_route->interface);
				continue;
			}
			
			for (int i = 0; i < 6; i++)
				eth_hdr->ethr_dhost[i] = arp_entry->mac[i];	

			get_interface_mac(best_route->interface, eth_hdr->ethr_shost);

			send_to_link(len, buf, best_route->interface);
			continue;

		} else if (ntohs(eth_hdr->ethr_type) == ETHERTYPE_ARP) {
			struct arp_hdr *arp_hdr = (struct arp_hdr *) (buf + sizeof(struct ether_hdr));
			
			if (ntohs(arp_hdr->opcode) == 1) { //ARP request
				if (arp_hdr->tprotoa == inet_addr(get_interface_ip(interface))) {
					char new_buf[MAX_PACKET_LEN];
					struct ether_hdr *new_eth_hdr = (struct ether_hdr *) new_buf;
					struct arp_hdr *new_arp_hdr = (struct arp_hdr *) (new_buf + sizeof(struct ether_hdr));

					memcpy(new_eth_hdr->ethr_dhost, arp_hdr->shwa, 6);
					get_interface_mac(interface, new_eth_hdr->ethr_shost);
					new_eth_hdr->ethr_type = htons(ETHERTYPE_ARP);

					new_arp_hdr->hw_type = htons(1); //ethernet
					new_arp_hdr->proto_type = htons(ETHERTYPE_IP);
					new_arp_hdr->hw_len = 6;
					new_arp_hdr->proto_len = 4;
					new_arp_hdr->opcode = htons(2); //ARP reply

					memcpy(new_arp_hdr->shwa, new_eth_hdr->ethr_shost, 6);
					new_arp_hdr->sprotoa = arp_hdr->tprotoa;

					memcpy(new_arp_hdr->thwa, arp_hdr->shwa, 6);
					new_arp_hdr->tprotoa = arp_hdr->sprotoa;

					send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), new_buf, interface);
				}
			} else if (ntohs(arp_hdr->opcode) == 2) { //ARP reply
				struct arp_table_entry *entry = get_arp_entry(arp_hdr->sprotoa, arp_table_len, arp_table);
				if (entry == NULL) {
					entry = &arp_table[arp_table_len++];
					entry->ip = arp_hdr->sprotoa;
					memcpy(entry->mac, arp_hdr->shwa, 6);
				}

				queue temp_queue = create_queue();
				while (!queue_empty(packet_queue)) {
					TPacket *packet = queue_deq(packet_queue);
					if (packet->next_hop == arp_hdr->sprotoa) {
						struct ether_hdr *eth_hdr_packet = (struct ether_hdr *) packet->data;
						for (int i = 0; i < 6; i++)
							eth_hdr_packet->ethr_dhost[i] = arp_hdr->shwa[i];
						get_interface_mac(packet->interface, eth_hdr_packet->ethr_shost);
						send_to_link(packet->len, packet->data, packet->interface);
						free(packet->data);
						free(packet);
					} else {
						queue_enq(temp_queue, packet);

					}
				}
				packet_queue = temp_queue;
			
			}
		}
	}
	free(route_table);
	free(arp_table);
}	
    // TODO: Implement the router forwarding logic

    /* Note that packets received are in network order,
		any header field which has more than 1 byte will need to be conerted to
		host order. For example, ntohs(eth_hdr->ether_type). The oposite is needed when
		sending a packet on the link, */


