import socket
import struct
import argparse
import random
import rudp_packet_stop_and_wait as rudp_packet
import time

# configurable Constants
LISTEN_IP = "0.0.0.0"
BUFFER_SIZE = 2048
ACK_LOSS_PROBABILITY = 0.1 # Loss for ACKs sent by receiver
HANDSHAKE_ACK_TIMEOUT = 2.0
MAX_SYN_ACK_RETRANSMISSIONS = 3

# RUDP Flags
SYN_FLAG = rudp_packet.SYN_FLAG
ACK_FLAG = rudp_packet.ACK_FLAG
FIN_FLAG = rudp_packet.FIN_FLAG
DAT_FLAG = rudp_packet.DAT_FLAG

# Helper Function for Handshake (perform_handshake_receiver)
def perform_handshake_receiver(sock, initial_packet_bytes, initial_addr, timeout_syn_ack, max_syn_ack_retries, loss_prob_ack):
    print("--- Starting 3-Way Handshake (Receiver) ---")
    parsed_seq, parsed_ack, parsed_flags, _, checksum_ok = rudp_packet.parse_packet(initial_packet_bytes)

    if not checksum_ok or parsed_flags is None or not (parsed_flags & SYN_FLAG):
        print(f"Handshake: Initial packet from {initial_addr} is not a valid SYN. ChecksumOK={checksum_ok}, Flags={parsed_flags}")
        return False, None, None, None 

    client_isn = parsed_seq
    sender_addr = initial_addr 
    print(f"Handshake: Received SYN (Seq={client_isn}) from {sender_addr}.")

    server_isn = random.randint(0, 65535) 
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

        # Simulate packet loss for SYN-ACK
        if random.random() < loss_prob_ack:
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

            if (ack_flags & ACK_FLAG) and not (ack_flags & SYN_FLAG) and \
               ack_seq == (client_isn + 1) and ack_ack == (server_isn + 1):
                print(f"Handshake: ACK for SYN-ACK received successfully (Seq={ack_seq}, Ack={ack_ack}).")
                print("--- Handshake Successful (Receiver) ---")
                return True, 0, sender_addr, None # Data seq starts at 0

            expected_data_seq_num_after_handshake = 0 
            if (ack_flags & DAT_FLAG) and ack_seq == expected_data_seq_num_after_handshake:
                print(f"Handshake: Received first Data packet (Seq={ack_seq}) instead of ACK for SYN-ACK. Assuming ACK was lost.")
                print("--- Handshake Implicitly Successful (Receiver) ---")
                return True, expected_data_seq_num_after_handshake, sender_addr, final_ack_bytes 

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


def main(listen_port, output_filename):
    print(f"RUDP Receiver started. Listening on {LISTEN_IP}:{listen_port}")
    print(f"Received data will be saved to '{output_filename}'")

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
    pending_first_data_packet = None
    fin_received_and_acked = False # New flag to ensure we break only once

    try:
        while not connection_established:
            print("Receiver: Waiting for initial SYN packet...")
            sock.settimeout(None) 
            try:
                initial_packet_bytes, initial_addr_candidate = sock.recvfrom(BUFFER_SIZE)
                
                handshake_success, next_expected_seq, confirmed_sender_addr, pending_data = \
                    perform_handshake_receiver(sock, initial_packet_bytes, initial_addr_candidate,
                                               HANDSHAKE_ACK_TIMEOUT, MAX_SYN_ACK_RETRANSMISSIONS,
                                               ACK_LOSS_PROBABILITY) # Pass ACK_LOSS_PROBABILITY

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

        # Main data/FIN receiving loop
        while not fin_received_and_acked: # Loop until FIN is processed and we are ready to exit
            packet_bytes_to_process = None
            addr_to_process = None

            if pending_first_data_packet:
                print("Processing pending first data packet from handshake phase.")
                packet_bytes_to_process = pending_first_data_packet
                addr_to_process = sender_addr 
                pending_first_data_packet = None 
            else:
                try:
                    # Set a timeout for receiving data to prevent indefinite blocking if sender dies
                    # This timeout can be relatively long.
                    sock.settimeout(30.0) # e.g., 30 seconds timeout for subsequent packets
                    packet_bytes_to_process, addr_to_process = sock.recvfrom(BUFFER_SIZE)
                except socket.timeout:
                    print("Receiver: Timeout waiting for data/FIN packet. Closing connection.")
                    # If we timeout here, it means the sender has likely disappeared without a FIN.
                    # We should close the connection.
                    fin_received_and_acked = True # Set flag to exit loop
                    continue # Go to top of loop, condition will make it exit
                except socket.error as e:
                    print(f"Socket error during recvfrom: {e}")
                    continue 

            if addr_to_process != sender_addr:
                 print(f"Warning: Received packet from an unexpected address {addr_to_process} (expected {sender_addr}). Ignoring.")
                 continue

            seq_num, ack_num, flags, data, checksum_ok = rudp_packet.parse_packet(packet_bytes_to_process)

            if not checksum_ok:
                print(f"Received corrupted packet from {sender_addr} (checksum failed). Discarding.")
                continue
            
            if flags is None: # Should be caught by checksum_ok=False if parse_packet is robust
                print(f"Received a packet from {sender_addr} that could not be parsed (flags is None after checksum OK). Discarding.")
                continue
            
            print(f"Received Packet: Seq={seq_num}, Ack={ack_num}, Flags={flags:#04x}, Size={len(packet_bytes_to_process)}, CSUM_OK from {sender_addr}")

            # Sata Packet (DAT) Handling
            if flags & DAT_FLAG:
                if seq_num == expected_seq_num:
                    print(f"Packet Seq={seq_num} is the expected one.")
                    if output_file is None:
                        try:
                            print(f"Opening output file: {output_filename}")
                            output_file = open(output_filename, 'wb')
                        except IOError as e:
                            print(f"Error: Cannot open output file '{output_filename}': {e}")
                            fin_received_and_acked = True # Critical error, prepare to exit
                            break # Exit this inner try, loop condition will handle exit
                    if output_file:
                        try:
                            output_file.write(data)
                            output_file.flush()
                            print(f"Written {len(data)} bytes to file.")
                        except IOError as e:
                                print(f"Error: Cannot write to output file: {e}")
                                fin_received_and_acked = True # Critical error
                                break
                    
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=expected_seq_num, flags=ACK_FLAG)
                    if ack_packet:
                        if random.random() < ACK_LOSS_PROBABILITY:
                                print(f"*** SIMULATION LOSS: ACK for Data Seq={expected_seq_num} NOT sent ***")
                        else:
                                print(f"Sending ACK for Data Seq={expected_seq_num}")
                                sock.sendto(ack_packet, sender_addr)
                    else:
                        print(f"Error creating ACK packet for Data Seq={expected_seq_num}")
                    expected_seq_num += 1

                elif seq_num < expected_seq_num:
                    print(f"Received duplicate Data packet Seq={seq_num} (expected {expected_seq_num}).")
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=seq_num, flags=ACK_FLAG)
                    if ack_packet:
                        # Loss simulation for duplicate ACKs is also important
                        if random.random() < ACK_LOSS_PROBABILITY:
                                print(f"*** SIMULATION LOSS: ACK (duplicate) for Data Seq={seq_num} NOT sent ***")
                        else:
                            print(f"Resending ACK for duplicate Data Seq={seq_num}")
                            sock.sendto(ack_packet, sender_addr)
                    else:
                        print(f"Error creating duplicate ACK packet for Data Seq={seq_num}")
                else: 
                    print(f"Received out-of-order Data packet Seq={seq_num} (expected {expected_seq_num}). Discarding.")
            
            # End Packet (FIN) Handling
            elif flags & FIN_FLAG:
                 print(f"Received FIN packet with Seq={seq_num}. Current expected_seq_num={expected_seq_num}.")
                 # The sender sends FIN with its current_seq_num, which is the *next* expected sequence number
                 # by the receiver IF more data were to come.
                 if seq_num == expected_seq_num : 
                    print(f"FIN Seq={seq_num} is valid and matches expected sequence.")
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=seq_num, flags=ACK_FLAG)
                    if ack_packet:
                        # ACK_LOSS_PROBABILITY here is critical. If it's high, sender might give up.
                        # For testing robust FIN closure, consider a lower loss for FIN ACK or no loss.
                        fin_ack_loss_sim = random.random() < ACK_LOSS_PROBABILITY 
                        # fin_ack_loss_sim = False # Uncomment to test without FIN ACK loss
                        if fin_ack_loss_sim:
                            print(f"*** SIMULATION LOSS: ACK for FIN Seq={seq_num} NOT sent ***")
                        else:
                            print(f"Sending ACK for FIN Seq={seq_num} to {sender_addr}")
                            sock.sendto(ack_packet, sender_addr)
                    else:
                        print(f"Error creating ACK for FIN Seq={seq_num}")

                    print("Receiver: FIN processed, ACK sent. Transmission complete from sender's perspective. Preparing to close.")
                    fin_received_and_acked = True # Set flag to exit the main receiving loop
                    # The loop condition 'while not fin_received_and_acked:' will now cause an exit.
                 elif seq_num < expected_seq_num:
                    # This could happen if a previous FIN was received, ACKed, but ACK was lost,
                    # and sender retransmits FIN, but we already processed some other packet in between
                    # (less likely in S&W if FIN means no more data).
                    # More likely: a very old FIN if seq numbers wrapped or something went very wrong.
                    # Or if FIN was for a previous connection attempt.
                    # If it's a FIN for an already processed segment number (as if it were data)
                    # it's a duplicate FIN in a sense.
                    # Sender's FIN seq num should always be expected_seq_num.
                    print(f"Received duplicate or old FIN packet with Seq={seq_num} (expected {expected_seq_num}). Resending ACK for {seq_num}.")
                    # Acking the received seq_num for this FIN is important if it's a retransmitted FIN
                    ack_packet = rudp_packet.create_packet(seq_num=0, ack_num=seq_num, flags=ACK_FLAG)
                    if ack_packet:
                        if random.random() < ACK_LOSS_PROBABILITY: # Still simulate loss
                            print(f"*** SIMULATION LOSS: ACK for (duplicate/old) FIN Seq={seq_num} NOT sent ***")
                        else:
                            print(f"Sending ACK for (duplicate/old) FIN Seq={seq_num}")
                            sock.sendto(ack_packet, sender_addr)
                    # We don't set fin_received_and_acked = True here, because this FIN seq num is not the current "final" one.
                    # We only fully close on FIN with seq_num == expected_seq_num.
                    # However, if the sender is only sending one FIN sequence number repeatedly,
                    # this branch might not be hit correctly if expected_seq_num changed.
                    # The key is that sender's FIN seq_num should remain constant during its FIN retransmissions.

                 else: # seq_num > expected_seq_num
                    print(f"Received FIN with future Seq={seq_num} (expected {expected_seq_num}). This is unusual. Ignoring.")
            
            elif flags & SYN_FLAG:
                print(f"Received unexpected SYN packet (Seq={seq_num}) after connection established. Sender might be restarting. Ignoring.")
                # Potentially, could re-initiate handshake if this happens, but for now, ignore.
            elif flags & ACK_FLAG:
                print(f"Received unexpected ACK-only packet (Seq={seq_num}, Ack={ack_num}) from {sender_addr}. Sender should not send these in S&W data phase. Ignoring.")
            else:
                print(f"Received packet with unknown/unexpected flags: {flags:#04x}. Ignoring.")

    finally:
        print("Receiver: Closing receiver resources...")
        if output_file and not output_file.closed:
            output_file.close()
            print("Output file closed.")
        if sock:
            sock.close()
            print("Socket closed.")
        print("Receiver has terminated.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RUDP Receiver with Handshake")
    parser.add_argument("listen_port", type=int, help="UDP port to listen on")
    parser.add_argument("output_filename", help="Name of the file to save received data")
    parser.add_argument("-l", "--loss", type=float, default=ACK_LOSS_PROBABILITY, 
                        help=f"ACK packet loss probability (default: {ACK_LOSS_PROBABILITY})")
    parser.add_argument("--htimeout_ack", type=float, default=HANDSHAKE_ACK_TIMEOUT,
                        help=f"Timeout for receiver waiting for final ACK of handshake (default: {HANDSHAKE_ACK_TIMEOUT})")

    args = parser.parse_args()
    ACK_LOSS_PROBABILITY = args.loss 
    HANDSHAKE_ACK_TIMEOUT = args.htimeout_ack

    main(args.listen_port, args.output_filename)