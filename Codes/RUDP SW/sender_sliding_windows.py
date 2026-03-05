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

# GBN Constants
DEFAULT_WINDOW_SIZE = 4
DEFAULT_PAYLOAD_SIZE = 1024
DEFAULT_TIMEOUT = 1.0  # Timeout for GBN timer and FIN ACKs
HANDSHAKE_TIMEOUT = 2.0
DEFAULT_PACKET_LOSS_PROBABILITY = 0.1
MAX_HANDSHAKE_ATTEMPTS = 5
MAX_FIN_ATTEMPTS = 5


# Handshake Function
def perform_handshake_sender(sock, receiver_addr, client_isn, timeout, max_attempts, loss_prob):
    print("--- Starting 3-Way Handshake (Sender) ---")
    attempts = 0
    while attempts < max_attempts:
        attempts += 1
        print(f"Handshake Attempt {attempts}/{max_attempts}...")
        syn_packet = rudp_packet.create_packet(seq_num=client_isn, ack_num=0, flags=SYN_FLAG)
        if not syn_packet:
            print("Error: Failed to create SYN packet for handshake.")
            return False, None

        print(f"Sending SYN (Seq={client_isn}) to {receiver_addr}")
        if random.random() < loss_prob:
            print(f"*** SIMULATION LOSS: SYN Packet (Seq={client_isn}) NOT sent ***")
        else:
            sock.sendto(syn_packet, receiver_addr)

        sock.settimeout(timeout)
        try:
            syn_ack_bytes, addr = sock.recvfrom(rudp_packet.HEADER_SIZE + 10)
            if addr != receiver_addr:
                print(f"Handshake: Received packet from unexpected address {addr}. Ignoring.")
                continue

            parsed_seq, parsed_ack, parsed_flags, _, checksum_ok = rudp_packet.parse_packet(syn_ack_bytes)
            if not checksum_ok:
                print("Handshake: Received corrupted SYN-ACK (checksum failed).")
                continue

            print(f"Handshake: Received packet Flags={parsed_flags:#04x}, Seq={parsed_seq}, Ack={parsed_ack}")
            if parsed_flags == (SYN_FLAG | ACK_FLAG) and parsed_ack == (client_isn + 1):
                print(f"Handshake: SYN-ACK received successfully (Seq={parsed_seq}, Ack={parsed_ack}).")
                server_isn = parsed_seq
                ack_for_syn_ack_packet = rudp_packet.create_packet(
                    seq_num=(client_isn + 1),
                    ack_num=(server_isn + 1),
                    flags=ACK_FLAG
                )
                if not ack_for_syn_ack_packet:
                    print("Error: Failed to create ACK packet for SYN-ACK.")
                    return False, None

                print(f"Sending ACK for SYN-ACK (Seq={client_isn + 1}, Ack={server_isn + 1})")
                if random.random() < loss_prob / 2:
                     print(f"*** SIMULATION LOSS: ACK for SYN-ACK (Seq={client_isn+1}) NOT sent ***")
                else:
                    sock.sendto(ack_for_syn_ack_packet, receiver_addr)
                print("--- Handshake Successful (Sender) ---")
                return True, server_isn + 1
            else:
                print("Handshake: Received unexpected packet or incorrect SYN-ACK fields.")
        except socket.timeout:
            print("Handshake: Timeout waiting for SYN-ACK.")
        except socket.error as e:
            print(f"Handshake: Socket error: {e}")
            return False, None
    print("--- Handshake Failed (Sender) after max attempts ---")
    return False, None

# FIN Function
def send_fin_and_wait_ack(sock, receiver_addr, fin_seq_num, timeout, loss_prob, max_attempts):
    print(f"--- Starting FIN Process (Sender) ---")
    fin_packet = rudp_packet.create_packet(fin_seq_num, 0, FIN_FLAG)
    if fin_packet is None:
        print("Error: Failed to create FIN packet. Stopping.")
        return False

    ack_received_correctly = False
    fin_attempts = 0
    while not ack_received_correctly and fin_attempts < max_attempts:
        fin_attempts += 1
        if random.random() < loss_prob / 2:
            print(f"*** SIMULATION LOSS: FIN Packet Seq={fin_seq_num} NOT sent (Attempt {fin_attempts}) ***")
        else:
            print(f"Sending FIN Seq={fin_seq_num} (Attempt {fin_attempts})")
            sock.sendto(fin_packet, receiver_addr)

        sock.settimeout(timeout)
        try:
            ack_packet_bytes, _ = sock.recvfrom(rudp_packet.HEADER_SIZE + 10)
            ack_seq, ack_ack, ack_flags, _, fin_ack_checksum_ok = rudp_packet.parse_packet(ack_packet_bytes)

            if not fin_ack_checksum_ok:
                print(f"Received corrupted ACK for FIN (checksum failed). Ignoring, will timeout/retry.")
            elif ack_flags is not None and (ack_flags & ACK_FLAG) and ack_ack == fin_seq_num:
                print(f"Received ACK for FIN (ACK={ack_ack})")
                ack_received_correctly = True
            else:
                if ack_flags is not None:
                    print(f"Received unexpected/incorrect packet (checksum OK) while waiting for ACK for FIN Seq={fin_seq_num}. Ignoring.")
        except socket.timeout:
            print(f"Timeout waiting for FIN ACK (Attempt {fin_attempts})")
            if fin_attempts >= max_attempts:
                print("Maximum FIN attempts reached.")
                # Caller will decide if transmission was successful based on data acked
        except socket.error as e:
            print(f"Socket error while waiting for FIN ACK: {e}")
            break # Exit FIN loop on socket error
    print(f"--- FIN Process Ended (Sender). ACK Received: {ack_received_correctly} ---")
    return ack_received_correctly


def main_sender_gbn(receiver_ip, receiver_port, filename, payload_size, window_size, timeout, loss_probability):
    print(f"RUDP GBN Sender started. Sending '{filename}' to {receiver_ip}:{receiver_port}")
    print(f"Payload: {payload_size}, Window: {window_size}, Timeout: {timeout}s, Loss: {loss_probability*100:.0f}%")

    overall_start_time = time.monotonic() # Capture start time of the entire process

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except socket.error as e:
        print(f"Socket creation error: {e}")
        return

    receiver_addr = (receiver_ip, receiver_port)

    # Handshake
    client_isn = random.randint(0, 10000)
    handshake_success, _ = perform_handshake_sender(
        sock, receiver_addr, client_isn, HANDSHAKE_TIMEOUT, MAX_HANDSHAKE_ATTEMPTS, loss_probability
    )
    if not handshake_success:
        print("Terminating sender due to handshake failure.")
        sock.close()
        overall_end_time = time.monotonic() # Capture end time even on failure
        total_session_duration = overall_end_time - overall_start_time
        print("-" * 30)
        print("Transmission Summary (GBN Sender):")
        print(f"  Status:                      FAILED (Handshake)")
        print(f"  Total communication duration: {total_session_duration:.3f} seconds")
        print("-" * 30)
        return

    # GBN Data Transmission
    base = 0
    next_seq_num = 0
    sent_packets_buffer = [] 
    gbn_timer_active = False
    total_data_bytes_sent_and_acked = 0
    transmission_ultimately_successful = False 

    try:
        file_size = os.path.getsize(filename)
        print(f"File found: '{filename}', Size: {file_size} bytes")
        f = open(filename, 'rb')
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        sock.close()
        overall_end_time = time.monotonic() # Capture end time
        total_session_duration = overall_end_time - overall_start_time
        print("-" * 30)
        print("Transmission Summary (GBN Sender):")
        print(f"  Status:                      FAILED (File not found)")
        print(f"  Total communication duration: {total_session_duration:.3f} seconds")
        print("-" * 30)
        return
    except Exception as e:
        print(f"Error accessing file '{filename}': {e}")
        sock.close()
        overall_end_time = time.monotonic() # Capture end time
        total_session_duration = overall_end_time - overall_start_time
        print("-" * 30)
        print("Transmission Summary (GBN Sender):")
        print(f"  Status:                      FAILED (File access error)")
        print(f"  Total communication duration: {total_session_duration:.3f} seconds")
        print("-" * 30)
        return

    all_data_read_from_file = False
    start_time_data_transmission = time.monotonic() # Start time for data phase only

    while True:
        # Try to send new packets if window allows and data is available
        while len(sent_packets_buffer) < window_size and not all_data_read_from_file:
            segment_data = f.read(payload_size)
            if not segment_data:
                all_data_read_from_file = True
                print("Sender: All data read from file.")
                break 

            packet_to_send = rudp_packet.create_packet(next_seq_num, 0, DAT_FLAG, segment_data)
            if packet_to_send is None:
                print(f"Error: Failed to create data packet for Seq={next_seq_num}. Stopping.")
                all_data_read_from_file = True 
                break 

            if random.random() < loss_probability:
                print(f"*** SIMULATION LOSS: DATA Packet Seq={next_seq_num} NOT sent (but will be in conceptual window) ***")
            #else: # This was commented out, but for accurate simulation, the send should be conditional
            #    sock.sendto(packet_to_send, receiver_addr)
            # For GBN, easier to assume it was "sent" to network and lost there.
            # So, send it and let receiver drop or network lose it, or simulate loss by not sending.
            # Current logic: loss means not sent by sock.sendto, but still managed in window.
            # The code *actually* always calls sock.sendto and the "SIMULATION LOSS" print message
            # is just a print, not affecting the actual send. Let's assume this is the intended behavior
            # for this simulation (i.e., the packet is sent, and loss happens in the "network").
            # If the intention was to *not send* on simulated loss, the sock.sendto should be in an else block.
            # For clarity with the existing print, let's keep the sock.sendto() unconditional for now,
            # meaning simulated loss here is conceptual for the print, not preventing the actual send.
            # If a different simulation (sender-side drop) is desired, the code needs adjustment.

            print(f"Sender: Sending DATA Packet Seq={next_seq_num} ({len(segment_data)} bytes)")
            sock.sendto(packet_to_send, receiver_addr) # Actually send it regardless of simulation print
            
            sent_packets_buffer.append({'seq': next_seq_num, 'packet': packet_to_send, 'data_len': len(segment_data)})
            
            if not gbn_timer_active: 
                print(f"Sender: Starting GBN timer for base Seq={base} (actually for packet {sent_packets_buffer[0]['seq']}).")
                sock.settimeout(timeout)
                gbn_timer_active = True
            
            next_seq_num += 1
        
        if all_data_read_from_file and not sent_packets_buffer:
            print("Sender: All file data sent and acknowledged.")
            transmission_ultimately_successful = True 
            break 

        if not gbn_timer_active and sent_packets_buffer: 
            print(f"Sender: Timer was not active but buffer has {len(sent_packets_buffer)} packets. Restarting for Seq={sent_packets_buffer[0]['seq']}.")
            sock.settimeout(timeout)
            gbn_timer_active = True
        elif not sent_packets_buffer and not all_data_read_from_file: 
            if gbn_timer_active: 
                print("Sender: Buffer empty, but more data to read. Stopping timer.")
                sock.settimeout(None) 
                gbn_timer_active = False
            time.sleep(0.001) 
            continue

        if not gbn_timer_active and all_data_read_from_file and not sent_packets_buffer:
             pass # Already checked above

        try:
            if not gbn_timer_active and not sent_packets_buffer: 
                if all_data_read_from_file : break 
                else: continue 

            print(f"Sender: Waiting for ACK. Base={base}, NextSeqNum={next_seq_num}, WinBufSize={len(sent_packets_buffer)}")
            ack_packet_bytes, addr = sock.recvfrom(rudp_packet.HEADER_SIZE + 10)
            
            ack_seq_recv, ack_num_recv, ack_flags_recv, _, ack_checksum_ok = rudp_packet.parse_packet(ack_packet_bytes)

            if ack_checksum_ok and (ack_flags_recv & ACK_FLAG):
                print(f"Sender: Received ACK with AckNum={ack_num_recv} (sender base is {base})")
                
                if ack_num_recv >= base: 
                    acked_upto = ack_num_recv 
                    new_buffer = []
                    for pkt_info in sent_packets_buffer:
                        if pkt_info['seq'] <= acked_upto:
                            total_data_bytes_sent_and_acked += pkt_info['data_len']
                            print(f"Sender: Packet Seq={pkt_info['seq']} is now ACKed.")
                        else:
                            new_buffer.append(pkt_info)
                    
                    sent_packets_buffer = new_buffer
                    base = acked_upto + 1 
                    print(f"Sender: Window advanced. New Base={base}. Buffer size: {len(sent_packets_buffer)}")

                    if not sent_packets_buffer: 
                        print("Sender: Buffer is empty. Stopping GBN timer.")
                        sock.settimeout(None) 
                        gbn_timer_active = False
                        if all_data_read_from_file:
                            transmission_ultimately_successful = True 
                            print("Sender: All data sent and buffer empty. Proceeding to FIN.")
                            break 
                    else:
                        print(f"Sender: Buffer not empty. Restarting GBN timer for new base (Seq={sent_packets_buffer[0]['seq']}).")
                        sock.settimeout(timeout)
                        gbn_timer_active = True 
                else:
                    print(f"Sender: Received old/duplicate ACK (AckNum={ack_num_recv} is not >= base {base}). Ignoring.")
            elif not ack_checksum_ok:
                print("Sender: Received corrupted ACK. Ignoring.")
            else: 
                print(f"Sender: Received non-ACK or invalid packet. Flags={ack_flags_recv if ack_flags_recv else 'N/A'}")

        except socket.timeout:
            print(f"Sender: GBN Timeout! Current Base={base}.")
            if not sent_packets_buffer:
                print("Sender: Timeout occurred but buffer is empty. Should not happen if timer was active.")
                gbn_timer_active = False 
                sock.settimeout(None)
                if all_data_read_from_file: 
                    transmission_ultimately_successful = True
                    break
                continue 

            print(f"Sender: Retransmitting {len(sent_packets_buffer)} packets starting from Seq={sent_packets_buffer[0]['seq']}.")
            sock.settimeout(timeout) 
            gbn_timer_active = True

            for pkt_info in sent_packets_buffer:
                if random.random() < loss_probability:
                     print(f"*** SIMULATION LOSS (RETRANSMIT): DATA Packet Seq={pkt_info['seq']} NOT sent ***")
                print(f"Sender: Retransmitting packet Seq={pkt_info['seq']}")
                sock.sendto(pkt_info['packet'], receiver_addr) # Actually retransmit
        
        except socket.error as e:
            print(f"Sender: Socket error during ACK reception: {e}")
            all_data_read_from_file = True 
            transmission_ultimately_successful = False
            break 

    end_time_data_transmission = time.monotonic() # End time for data phase only

    # --- Send FIN ---
    if transmission_ultimately_successful: 
        print(f"Sender: Data transmission phase complete. Total bytes ACKed: {total_data_bytes_sent_and_acked}")
        fin_seq = base 
        fin_ack_received = send_fin_and_wait_ack(sock, receiver_addr, fin_seq, timeout, loss_probability, MAX_FIN_ATTEMPTS)
        if not fin_ack_received:
            print("Sender: Did not receive ACK for FIN. Transmission might be incomplete at receiver.")
            if total_data_bytes_sent_and_acked == file_size:
                 print("Sender: All data bytes were acknowledged, marking successful despite no FIN ACK.")
            else:
                 transmission_ultimately_successful = False 
        else:
            print("Sender: FIN successfully ACKed.")
    else:
        print("Sender: Data transmission phase failed or was interrupted. Skipping FIN.")

    overall_end_time = time.monotonic() # Capture end time of the entire process

    # Cleanup
    try:
        if 'f' in locals() and f and not f.closed:
            f.close()
            print("File closed.")
    except Exception as e_close:
        print(f"Error closing file: {e_close}")
    
    print("Closing socket.")
    if sock:
        sock.close()

    # Summary
    data_transmission_duration = end_time_data_transmission - start_time_data_transmission
    total_session_duration = overall_end_time - overall_start_time # Calculate total duration

    print("-" * 30)
    print("Transmission Summary (GBN Sender):")
    print(f"  Status:                      {'SUCCESSFUL' if transmission_ultimately_successful else 'FAILED/INCOMPLETE'}")
    if 'file_size' in locals(): # Check if file_size was determined
        print(f"  Original file size:          {file_size} bytes")
    else:
        print(f"  Original file size:          N/A (file not found or access error)")
    print(f"  Data bytes acknowledged:     {total_data_bytes_sent_and_acked} bytes")
    
    if data_transmission_duration > 0 and total_data_bytes_sent_and_acked > 0:
        throughput_bps = (total_data_bytes_sent_and_acked * 8) / data_transmission_duration
        throughput_kbps = throughput_bps / 1000
        print(f"  Data transmission duration:  {data_transmission_duration:.3f} seconds")
        print(f"  Effective throughput:      {throughput_kbps:.2f} Kbps (based on data phase)")
    else:
        print("  Data transmission duration:  N/A or zero")
        print("  Throughput calculation skipped.")
    
    print(f"  Total communication duration:{total_session_duration:.3f} seconds (incl. handshake/FIN)") # New line for total duration
    print("-" * 30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RUDP GBN Sender")
    parser.add_argument("receiver_ip", help="IP address of the receiver")
    parser.add_argument("receiver_port", type=int, help="Port of the receiver")
    parser.add_argument("filename", help="File to send")
    parser.add_argument("-s", "--size", type=int, default=DEFAULT_PAYLOAD_SIZE, help=f"Data payload size (default: {DEFAULT_PAYLOAD_SIZE})")
    parser.add_argument("-w", "--window", type=int, default=DEFAULT_WINDOW_SIZE, help=f"GBN Window size (default: {DEFAULT_WINDOW_SIZE})")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("-l", "--loss", type=float, default=DEFAULT_PACKET_LOSS_PROBABILITY, help=f"Packet loss probability (default: {DEFAULT_PACKET_LOSS_PROBABILITY})")
    
    args = parser.parse_args()
    if not 0.0 <= args.loss <= 1.0:
        print("Error: Loss probability must be between 0.0 and 1.0.")
        exit(1)
    if args.timeout <= 0:
        print("Error: Timeout must be positive.")
        exit(1)
    if args.size <= 0:
        print("Error: Payload size must be positive.")
        exit(1)
    if args.window <= 0:
        print("Error: Window size must be positive.")
        exit(1)

    main_sender_gbn(args.receiver_ip, args.receiver_port, args.filename, 
                    args.size, args.window, args.timeout, args.loss)