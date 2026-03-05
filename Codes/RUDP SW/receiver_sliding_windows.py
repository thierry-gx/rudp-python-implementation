import socket
import time
import random
import argparse
import os
import rudp_packet_sliding_windows as rudp_packet

# RUDP Flags
SYN_FLAG = rudp_packet.SYN_FLAG
ACK_FLAG = rudp_packet.ACK_FLAG
FIN_FLAG = rudp_packet.FIN_FLAG
DAT_FLAG = rudp_packet.DAT_FLAG

# GBN Receiver Constants
LISTEN_IP = "0.0.0.0"
BUFFER_SIZE = 2048 # Header + Max Payload
ACK_LOSS_PROBABILITY = 0.1 # Probability of receiver's ACK getting lost
HANDSHAKE_ACK_TIMEOUT = 2.0 # Timeout for receiver waiting for final ACK of handshake
MAX_SYN_ACK_RETRANSMISSIONS = 3

# Handshake Function
def perform_handshake_receiver(sock, initial_packet_bytes, initial_addr, timeout_syn_ack, max_syn_ack_retries, loss_prob_ack):
    print("--- Starting 3-Way Handshake (Receiver) ---")
    parsed_seq, parsed_ack, parsed_flags, _, checksum_ok = rudp_packet.parse_packet(initial_packet_bytes)

    if not checksum_ok or parsed_flags is None or not (parsed_flags & SYN_FLAG):
        print(f"Handshake: Initial packet from {initial_addr} is not a valid SYN. ChecksumOK={checksum_ok}, Flags={parsed_flags}")
        return False, None, None, None 

    client_isn = parsed_seq
    sender_addr = initial_addr 
    print(f"Handshake: Received SYN (Seq={client_isn}) from {sender_addr}.")

    server_isn = random.randint(0, 10000) 
    syn_ack_packet = rudp_packet.create_packet(
        seq_num=server_isn,
        ack_num=(client_isn + 1),
        flags=(SYN_FLAG | ACK_FLAG)
    )
    if not syn_ack_packet:
        print("Error: Failed to create SYN-ACK packet.")
        return False, None, None, None

    syn_ack_attempts = 0
    while syn_ack_attempts <= max_syn_ack_retries: 
        if syn_ack_attempts > 0:
            print(f"Handshake: Retransmitting SYN-ACK (Attempt {syn_ack_attempts}/{max_syn_ack_retries})")

        print(f"Handshake: Sending SYN-ACK (Seq={server_isn}, Ack={client_isn + 1}) to {sender_addr}")
        if random.random() < loss_prob_ack: # Simulate loss of our SYN-ACK
             print(f"*** SIMULATION LOSS: SYN-ACK Packet (Seq={server_isn}) NOT sent (Attempt {syn_ack_attempts}) ***")
        else:
            sock.sendto(syn_ack_packet, sender_addr)

        sock.settimeout(timeout_syn_ack)
        try:
            final_ack_bytes, addr = sock.recvfrom(BUFFER_SIZE) 
            if addr != sender_addr:
                print(f"Handshake: Received packet from unexpected address {addr} while waiting for ACK of SYN-ACK. Ignoring.")
                if syn_ack_attempts < max_syn_ack_retries: 
                    syn_ack_attempts += 1
                    continue
                else:
                    break 

            ack_seq, ack_ack, ack_flags, ack_data, ack_checksum_ok = rudp_packet.parse_packet(final_ack_bytes)

            if not ack_checksum_ok:
                print("Handshake: Received corrupted final ACK or Data (checksum failed).")
                if syn_ack_attempts < max_syn_ack_retries:
                    syn_ack_attempts += 1
                    continue
                else:
                    break 

            print(f"Handshake: Received packet Flags={ack_flags:#04x}, Seq={ack_seq}, Ack={ack_ack} while expecting ACK of SYN-ACK or Data.")

            # Case 1: Correct ACK for SYN-ACK
            if (ack_flags & ACK_FLAG) and not (ack_flags & SYN_FLAG) and \
               ack_seq == (client_isn + 1) and ack_ack == (server_isn + 1):
                print(f"Handshake: ACK for SYN-ACK received successfully (Seq={ack_seq}, Ack={ack_ack}).")
                print("--- Handshake Successful (Receiver) ---")
                # Sender GBN starts data seq_num from 0 after handshake
                return True, 0, sender_addr, None 

            # Case 2: Sender's ACK for SYN-ACK was lost, and it sent data immediately.
            # Sender GBN starts data seq_num from 0.
            expected_data_seq_num_after_handshake = 0
            if (ack_flags & DAT_FLAG) and ack_seq == expected_data_seq_num_after_handshake:
                print(f"Handshake: Received first Data packet (Seq={ack_seq}) instead of ACK for SYN-ACK. Assuming ACK was lost.")
                print("--- Handshake Implicitly Successful (Receiver) ---")
                return True, expected_data_seq_num_after_handshake, sender_addr, final_ack_bytes 

            # Case 3: Sender retransmitted its initial SYN
            elif (ack_flags & SYN_FLAG) and not (ack_flags & ACK_FLAG) and ack_seq == client_isn:
                print("Handshake: Received retransmitted SYN from client. Our SYN-ACK was likely lost. Resending SYN-ACK.")
                if syn_ack_attempts < max_syn_ack_retries:
                    syn_ack_attempts += 1 
                else:
                    print("Handshake: Max retries for SYN-ACK reached after re-receiving SYN.")
                    break 
                continue 
            else:
                print("Handshake: Received unexpected packet while waiting for ACK of SYN-ACK.")
                if syn_ack_attempts < max_syn_ack_retries:
                    syn_ack_attempts += 1
                    continue
                else:
                    break
        except socket.timeout:
            print("Handshake: Timeout waiting for ACK of SYN-ACK from client.")
            if syn_ack_attempts < max_syn_ack_retries:
                syn_ack_attempts += 1
            else:
                print("Handshake: Max retries for SYN-ACK reached after timeout.")
                break 
    print("--- Handshake Failed (Receiver) ---")
    return False, None, None, None


def main_receiver_gbn(listen_port, output_filename, ack_loss_prob):
    print(f"RUDP GBN Receiver started. Listening on {LISTEN_IP}:{listen_port}")
    print(f"Output file: '{output_filename}', ACK Loss Sim: {ack_loss_prob*100:.0f}%")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((LISTEN_IP, listen_port))
    except socket.error as e:
        print(f"Socket creation or bind error: {e}")
        return
    except OverflowError:
         print(f"Error: Port {listen_port} is invalid.")
         return

    output_file = None
    connection_established = False
    expected_seq_num = 0 
    sender_addr = None
    pending_first_data_packet = None # If data arrives instead of final ACK of handshake
    fin_received_and_acked = False 
    last_acked_seq_num = -1 # To help with sending duplicate ACKs

    try:
        # Handshake Phase
        while not connection_established:
            print("Receiver: Waiting for initial SYN packet...")
            sock.settimeout(None) 
            try:
                initial_packet_bytes, initial_addr_candidate = sock.recvfrom(BUFFER_SIZE)
                
                handshake_success, next_expected_seq, confirmed_sender_addr, pending_data = \
                    perform_handshake_receiver(sock, initial_packet_bytes, initial_addr_candidate,
                                               HANDSHAKE_ACK_TIMEOUT, MAX_SYN_ACK_RETRANSMISSIONS,
                                               ack_loss_prob) # Pass configured ACK loss

                if handshake_success:
                    connection_established = True
                    expected_seq_num = next_expected_seq 
                    sender_addr = confirmed_sender_addr
                    pending_first_data_packet = pending_data 
                    print(f"Receiver: Connection established with {sender_addr}. Expected data SeqNum: {expected_seq_num}")
                else:
                    print(f"Receiver: Handshake failed with {initial_addr_candidate}. Awaiting new connection attempt.")
            except socket.error as e:
                 print(f"Receiver: Socket error waiting for initial SYN: {e}")
                 time.sleep(1) 
                 continue 
            except Exception as e:
                print(f"Receiver: Unexpected error during initial listen/handshake phase: {e}")
                return 

        # GBN Data/FIN Receiving Loop
        while not fin_received_and_acked:
            packet_bytes_to_process = None
            addr_to_process = None # Should be sender_addr once connection is up

            if pending_first_data_packet:
                print("Receiver: Processing pending first data packet from handshake phase.")
                packet_bytes_to_process = pending_first_data_packet
                addr_to_process = sender_addr 
                pending_first_data_packet = None 
            else:
                try:
                    # Set a timeout for receiving data to prevent indefinite blocking
                    sock.settimeout(30.0) # e.g., 30 seconds, adjust as needed
                    packet_bytes_to_process, addr_to_process = sock.recvfrom(BUFFER_SIZE)
                except socket.timeout:
                    print("Receiver: Timeout waiting for data/FIN packet. Assuming connection lost.")
                    fin_received_and_acked = True 
                    continue 
                except socket.error as e:
                    print(f"Socket error during recvfrom: {e}")
                    continue

            if addr_to_process != sender_addr:
                 print(f"Warning: Received packet from an unexpected address {addr_to_process} (expected {sender_addr}). Ignoring.")
                 continue

            # Parse the packet
            seq_num, ack_num_recv, flags, data, checksum_ok = rudp_packet.parse_packet(packet_bytes_to_process)

            if not checksum_ok:
                print(f"Receiver: Received corrupted packet from {sender_addr} (checksum failed). Discarding.")
                continue
            
            if flags is None: # Should be caught by checksum_ok=False
                print(f"Receiver: Packet parsing failed (flags is None) from {sender_addr}. Discarding.")
                continue
            
            print(f"Receiver: Got Packet: Seq={seq_num}, AckRecv={ack_num_recv}, Flags={flags:#04x}, DataLen={len(data)}")

            # DAT Packet Handling (GBN Logic)
            if flags & DAT_FLAG:
                if seq_num == expected_seq_num:
                    # Packet is in-order and expected
                    print(f"Receiver: DATA Packet Seq={seq_num} is IN-ORDER. Accepting.")
                    
                    # Open file if not already open
                    if output_file is None:
                        try:
                            output_file = open(output_filename, 'wb')
                            print(f"Output file '{output_filename}' opened.")
                        except IOError as e:
                            print(f"Error: Cannot open output file '{output_filename}': {e}")
                            fin_received_and_acked = True # Critical error, exit
                            break 
                    
                    # Write data to file
                    if output_file:
                        try:
                            output_file.write(data)
                            output_file.flush() # Ensure data is written
                        except IOError as e:
                            print(f"Error writing to output file: {e}")
                            fin_received_and_acked = True # Critical error
                            break
                    
                    # Send ACK for the received packet
                    # In GBN, ACK 'K' means packet 'K' (and all before it) received.
                    ack_to_send_num = seq_num 
                    print(f"Receiver: Sending ACK for Seq={ack_to_send_num}")
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=ack_to_send_num, flags=ACK_FLAG)
                    if ack_packet:
                        if random.random() < ack_loss_prob:
                            print(f"*** SIMULATION LOSS: ACK for DATA Seq={ack_to_send_num} NOT sent ***")
                        else:
                            sock.sendto(ack_packet, sender_addr)
                        last_acked_seq_num = ack_to_send_num # Update last ACKed seq num
                    else:
                        print(f"Error creating ACK for DATA Seq={ack_to_send_num}")
                    
                    expected_seq_num += 1 # Move window
                
                else: # Packet is out-of-order or a duplicate
                    print(f"Receiver: DATA Packet Seq={seq_num} is OUT-OF-ORDER (expected {expected_seq_num}). Discarding data.")
                    # Resend ACK for the last successfully received IN-ORDER packet
                    # This helps sender if its window needs to slide or if previous ACKs were lost.
                    # Only send if we have ACKed something before (last_acked_seq_num >= 0).
                    if last_acked_seq_num >= 0:
                        print(f"Receiver: Resending ACK for last in-order Seq={last_acked_seq_num} due to out-of-order Seq={seq_num}.")
                        ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=last_acked_seq_num, flags=ACK_FLAG)
                        if ack_packet:
                            # Also simulate loss for these duplicate ACKs
                            if random.random() < ack_loss_prob:
                                print(f"*** SIMULATION LOSS: Duplicate ACK for Seq={last_acked_seq_num} NOT sent ***")
                            else:
                                sock.sendto(ack_packet, sender_addr)
                        else:
                             print(f"Error creating duplicate ACK for Seq={last_acked_seq_num}")
                    else:
                        # This case means we haven't even ACKed seq 0 yet,
                        # so sender will just timeout for its base=0 packet.
                        print(f"Receiver: Out-of-order Seq={seq_num}, but no prior in-order packet to ACK. Sender will timeout.")

            #FIN Packet Handling
            elif flags & FIN_FLAG:
                print(f"Receiver: Received FIN packet with Seq={seq_num}. Expected FIN Seq based on data: {expected_seq_num}.")
                # Sender sends FIN with seq_num = next_seq_num after all data is ACKed.
                # So, FIN's seq_num should match current expected_seq_num.
                if seq_num == expected_seq_num:
                    print(f"Receiver: FIN Seq={seq_num} is valid.")
                    ack_fin_num = seq_num
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=ack_fin_num, flags=ACK_FLAG)
                    if ack_packet:
                        if random.random() < ack_loss_prob: # Simulate loss of FIN ACK
                            print(f"*** SIMULATION LOSS: ACK for FIN Seq={ack_fin_num} NOT sent ***")
                        else:
                            print(f"Sending ACK for FIN Seq={ack_fin_num}")
                            sock.sendto(ack_packet, sender_addr)
                    else:
                        print(f"Error creating ACK for FIN Seq={ack_fin_num}")
                    
                    print("Receiver: FIN processed, ACK sent. Connection closing.")
                    fin_received_and_acked = True # Signal to exit main loop
                
                elif seq_num < expected_seq_num: # Duplicate FIN for an already passed sequence
                    print(f"Receiver: Received duplicate/old FIN with Seq={seq_num} (expected {expected_seq_num}). Resending ACK for {seq_num}.")
                    # This FIN is for a sequence number that we've already moved past.
                    # Still, we should ACK it to help the sender complete its FIN process if its previous FIN ACKs were lost.
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=seq_num, flags=ACK_FLAG)
                    if ack_packet:
                        if random.random() < ack_loss_prob:
                            print(f"*** SIMULATION LOSS: ACK for duplicate/old FIN Seq={seq_num} NOT sent ***")
                        else:
                            sock.sendto(ack_packet, sender_addr)
                    # We don't set fin_received_and_acked = True here, as this is not the "current" FIN.
                    # The sender should eventually send a FIN with the correct sequence number or give up.
                else: # FIN with seq_num > expected_seq_num
                     print(f"Receiver: FIN packet Seq={seq_num} is out-of-order/future (expected {expected_seq_num}). Ignoring.")
                     # We might send an ACK for last_acked_seq_num here too, similar to out-of-order DATA.
                     if last_acked_seq_num >=0:
                        ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=last_acked_seq_num, flags=ACK_FLAG)
                        if ack_packet: sock.sendto(ack_packet, sender_addr) # Best effort send

            # --- Other Packet Types (e.g., unexpected SYN or pure ACK from sender) ---
            elif flags & SYN_FLAG:
                print(f"Receiver: Received unexpected SYN from {sender_addr} after connection established. Ignoring.")
                # Could re-ACK the handshake if state allows, but GBN assumes one connection at a time.
            elif flags & ACK_FLAG : # Pure ACK, not expected by receiver in GBN normally
                print(f"Receiver: Received unexpected pure ACK from {sender_addr}. Ignoring.")
            else:
                print(f"Receiver: Received packet with unknown flags {flags:#04x} from {sender_addr}. Ignoring.")

    finally:
        print("Receiver: Closing receiver resources...")
        if output_file and not output_file.closed:
            output_file.close()
            print(f"Output file '{output_filename}' closed.")
        if sock:
            sock.close()
            print("Socket closed.")
        print("Receiver has terminated.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RUDP GBN Receiver")
    parser.add_argument("listen_port", type=int, help="UDP port to listen on")
    parser.add_argument("output_filename", help="Name of the file to save received data")
    parser.add_argument("-l", "--loss", type=float, default=ACK_LOSS_PROBABILITY, 
                        help=f"Receiver's ACK packet loss probability (default: {ACK_LOSS_PROBABILITY})")
    
    args = parser.parse_args()
    if not 0.0 <= args.loss <= 1.0:
        print("Error: ACK loss probability must be between 0.0 and 1.0.")
        exit(1)

    # Update global ACK_LOSS_PROBABILITY from command line arg for the main function
    # Note: The perform_handshake_receiver also uses a loss_prob_ack argument.
    # We pass args.loss to main_receiver_gbn which then passes it to perform_handshake_receiver.
    main_receiver_gbn(args.listen_port, args.output_filename, args.loss)