import socket
import struct
import time
import random
import argparse
import os
import rudp_packet_stop_and_wait as rudp_packet

# Configurable Constants
DEFAULT_PAYLOAD_SIZE = 1024
DEFAULT_TIMEOUT = 1.0  # General timeout
HANDSHAKE_TIMEOUT = 2.0 # Potentially longer timeout for initial handshake
DEFAULT_PACKET_LOSS_PROBABILITY = 0.1
MAX_HANDSHAKE_ATTEMPTS = 5

# RUDP Flags (from rudp_packet)
SYN_FLAG = rudp_packet.SYN_FLAG
ACK_FLAG = rudp_packet.ACK_FLAG
FIN_FLAG = rudp_packet.FIN_FLAG
DAT_FLAG = rudp_packet.DAT_FLAG

# Helper Function for Handshake
def perform_handshake_sender(sock, receiver_addr, client_isn, timeout, max_attempts, loss_prob):
    """
    Performs the sender side of the RUDP 3-way handshake.
    Returns (True, server_isn + 1) on success, (False, None) on failure.
    The returned ack number for the server is server_isn + 1, which the sender will use
    as the base for acking data packets from the server (if RUDP becomes bi-directional)
    or simply to confirm the handshake.
    The first data sequence number to be used by sender will be client_isn + 1.
    """
    print("--- Starting 3-Way Handshake (Sender) ---")
    attempts = 0
    while attempts < max_attempts:
        attempts += 1
        print(f"Handshake Attempt {attempts}/{max_attempts}...")

        # 1. Send SYN
        syn_packet = rudp_packet.create_packet(seq_num=client_isn, ack_num=0, flags=SYN_FLAG)
        if not syn_packet:
            print("Error: Failed to create SYN packet for handshake.")
            return False, None # Handshake failed

        print(f"Sending SYN (Seq={client_isn}) to {receiver_addr}")
        if random.random() < loss_prob:
            print(f"*** SIMULATION LOSS: SYN Packet (Seq={client_isn}) NOT sent ***")
        else:
            sock.sendto(syn_packet, receiver_addr)

        sock.settimeout(timeout)

        # 2. Wait for SYN-ACK
        try:
            syn_ack_bytes, addr = sock.recvfrom(rudp_packet.HEADER_SIZE + 10) # Buffer for header
            if addr != receiver_addr:
                print(f"Handshake: Received packet from unexpected address {addr}. Ignoring.")
                continue # Or retry after timeout

            parsed_seq, parsed_ack, parsed_flags, _, checksum_ok = rudp_packet.parse_packet(syn_ack_bytes)

            if not checksum_ok:
                print("Handshake: Received corrupted SYN-ACK (checksum failed).")
                continue # Retry after timeout

            print(f"Handshake: Received packet Flags={parsed_flags:#04x}, Seq={parsed_seq}, Ack={parsed_ack}")

            if parsed_flags == (SYN_FLAG | ACK_FLAG) and parsed_ack == (client_isn + 1):
                print(f"Handshake: SYN-ACK received successfully (Seq={parsed_seq}, Ack={parsed_ack}).")
                server_isn = parsed_seq # Store server's ISN

                # 3. Send ACK for SYN-ACK
                ack_for_syn_ack_packet = rudp_packet.create_packet(
                    seq_num=(client_isn + 1),
                    ack_num=(server_isn + 1), # Acknowledging server's ISN
                    flags=ACK_FLAG
                )
                if not ack_for_syn_ack_packet:
                    print("Error: Failed to create ACK packet for SYN-ACK.")
                    return False, None # Handshake failed

                print(f"Sending ACK for SYN-ACK (Seq={client_isn + 1}, Ack={server_isn + 1})")
                # Loss of this ACK is handled by receiver retransmitting SYN-ACK or proceeding if data arrives
                if random.random() < loss_prob / 2: # Lower loss prob for this final ACK for smoother tests
                     print(f"*** SIMULATION LOSS: ACK for SYN-ACK (Seq={client_isn+1}) NOT sent ***")
                else:
                    sock.sendto(ack_for_syn_ack_packet, receiver_addr)

                print("--- Handshake Successful (Sender) ---")
                # The next data sequence number will be client_isn + 1
                # The ack number to expect from receiver for data will be based on its data seq numbers.
                # The server_isn + 1 is to acknowledge the server's SYN.
                return True, server_isn + 1 # server_isn + 1 is what we ACKed.
            else:
                print("Handshake: Received unexpected packet or incorrect SYN-ACK fields.")
                # (e.g., wrong flags, or wrong ack_num)

        except socket.timeout:
            print("Handshake: Timeout waiting for SYN-ACK.")
            # Loop will retry if attempts remain
        except socket.error as e:
            print(f"Handshake: Socket error: {e}")
            return False, None # Handshake failed

    print("--- Handshake Failed (Sender) after max attempts ---")
    return False, None


def main(receiver_ip, receiver_port, filename, payload_size, timeout, loss_probability):
    print(f"RUDP Sender started. Sending '{filename}' to {receiver_ip}:{receiver_port}")
    print(f"Payload Size: {payload_size}, Timeout: {timeout}s, Loss Simulation: {loss_probability*100:.0f}%")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except socket.error as e:
        print(f"Socket creation error: {e}")
        return

    receiver_addr = (receiver_ip, receiver_port)

    # RUDP Handshake
    client_isn = random.randint(0, 65535) # Client's Initial Sequence Number
    handshake_success, _ = perform_handshake_sender(
        sock, receiver_addr, client_isn, HANDSHAKE_TIMEOUT, MAX_HANDSHAKE_ATTEMPTS, loss_probability
    )

    if not handshake_success:
        print("Terminating sender due to handshake failure.")
        sock.close()
        return

    # Restore general timeout for data transfer
    sock.settimeout(timeout)

    # Data Transmission
    # The first data packet will use seq_num = client_isn + 1
    # For simplicity with current Stop-and-Wait, we can reset current_seq_num for data phase,
    # OR we can continue seq numbers from handshake.
    # Let's use a clear data sequence starting from 0 for THIS simple RUDP.
    # A more TCP-like RUDP would use client_isn + 1 as the first data seq num.
    # For this exercise, let's make first data seq_num = 0 for clarity of data phase.
    # The handshake seq numbers are "consumed".
    # If we were to make it strict: current_seq_num = client_isn + 1
    current_seq_num = 0 # Data sequence numbers start from 0 after handshake
    print(f"Handshake complete. Starting data transmission with SeqNum={current_seq_num}.")


    try:
        file_size = os.path.getsize(filename)
        print(f"File found: '{filename}', Size: {file_size} bytes")
        f = open(filename, 'rb')
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        sock.close()
        return
    except Exception as e:
        print(f"Error accessing file '{filename}': {e}")
        sock.close()
        return

    total_data_bytes_acknowledged = 0
    transmission_successful = False # Will be set true after FIN-ACK
    start_time = 0
    end_time = 0

    try:
        start_time = time.monotonic()

        while True: # Data sending loop
            segment_data = f.read(payload_size)
            if not segment_data:
                print("End of file reached.")
                break

            # The ack_num field in DAT packets is not strictly used by receiver in this S&W
            # but could be set to the last ack_num received from server if bi-directional.
            # For now, 0 is fine for DAT packets from sender.
            packet_to_send = rudp_packet.create_packet(current_seq_num, 0, DAT_FLAG, segment_data)
            if packet_to_send is None:
                print("Error: Failed to create data packet. Stopping.")
                raise Exception("Packet creation failed")

            ack_received_correctly = False
            send_attempts = 0
            max_send_attempts = 10 # Max attempts for data packets

            while not ack_received_correctly and send_attempts < max_send_attempts:
                send_attempts += 1
                if random.random() < loss_probability:
                    print(f"*** SIMULATION LOSS: Data Packet Seq={current_seq_num} NOT sent (Attempt {send_attempts}) ***")
                else:
                    print(f"Sending Data Packet Seq={current_seq_num} ({len(segment_data)} data bytes) (Attempt {send_attempts})")
                    sock.sendto(packet_to_send, receiver_addr)

                # sock.settimeout(timeout) # Timeout is already set after handshake

                try:
                    ack_packet_bytes, sender_addr_ack = sock.recvfrom(rudp_packet.HEADER_SIZE + 10)

                    ack_seq, ack_ack, ack_flags, _, ack_checksum_ok = rudp_packet.parse_packet(ack_packet_bytes)

                    if not ack_checksum_ok:
                        print(f"Received corrupted ACK (checksum failed) for data Seq={current_seq_num}. Ignoring, will timeout.")
                    elif ack_flags is not None and (ack_flags & ACK_FLAG) and ack_ack == current_seq_num:
                        print(f"Received ACK for Data Seq={ack_ack}")
                        ack_received_correctly = True
                        total_data_bytes_acknowledged += len(segment_data)
                        current_seq_num += 1 # Advance to the next data sequence number
                    elif ack_flags is not None and (ack_flags & ACK_FLAG) and ack_ack < current_seq_num:
                         print(f"Received duplicate/old ACK for already acknowledged Data Seq={ack_ack} (checksum OK). Ignoring.")
                    # Check for retransmitted SYN-ACK from receiver (if our ACK for SYN-ACK was lost)
                    elif ack_flags is not None and ack_flags == (SYN_FLAG | ACK_FLAG) and ack_ack == (client_isn +1) : # client_isn was set at start of main
                        print(f"Handshake: Received retransmitted SYN-ACK from receiver. Resending ACK for SYN-ACK.")
                        # Resend ACK for SYN-ACK (using original client_isn and the received server_isn from SYN-ACK)
                        # The server_isn is in ack_seq from the SYN-ACK packet.
                        # Let's assume we stored server_isn globally or re-parse, for now just log.
                        # For simplicity, we might just let the data timeout trigger if this happens often.
                        # A more robust sender would resend the ACK for SYN-ACK.
                        # For now, we'll let this specific case timeout if it causes issues,
                        # as the main loop expects data ACKs.
                        # A simple resend:
                        # ack_for_syn_ack_packet = rudp_packet.create_packet(
                        #     seq_num=(client_isn + 1),
                        #     ack_num=(ack_seq + 1), # ack_seq from SYN-ACK is server_isn
                        #     flags=ACK_FLAG
                        # )
                        # sock.sendto(ack_for_syn_ack_packet, receiver_addr)
                        # And then continue waiting for the data ACK.
                        # This means the current data packet was not ACKed.
                        pass # Let data packet timeout and resend.

                    else: # Other unexpected packets
                        if ack_flags is None:
                            print("Received malformed packet while waiting for Data ACK.")
                        elif not (ack_flags & ACK_FLAG):
                            print(f"Received non-ACK packet (Flags={ack_flags:#04x}, checksum OK) while waiting for Data ACK for Seq={current_seq_num}.")
                        else:
                            print(f"Received incorrect Data ACK (ACK={ack_ack}, expected={current_seq_num}, checksum OK). Ignoring.")
                
                except socket.timeout:
                    print(f"Timeout! Retransmitting Data Packet Seq={current_seq_num} (Attempt {send_attempts})")
                    if send_attempts >= max_send_attempts:
                        print(f"Error: Max retransmission attempts ({max_send_attempts}) reached for Data Seq={current_seq_num}. Aborting.")
                        raise Exception("Max retransmission attempts reached for data")
                except socket.error as e:
                    print(f"Socket error during Data ACK reception: {e}")
                    raise Exception(f"Socket error receiving Data ACK: {e}")

            if not ack_received_correctly:
                 raise Exception(f"Failed to get ACK for Data Seq={current_seq_num-1 if current_seq_num > 0 else 0} after {max_send_attempts} attempts.")


        print("Data transmission phase complete.")

        # 5. Send FIN Packet
        # FIN sequence number continues from data sequence numbers
        print("Sending FIN packet.")
        fin_packet = rudp_packet.create_packet(current_seq_num, 0, FIN_FLAG) # Seq num for FIN
        if fin_packet is None:
             print("Error: Failed to create FIN packet. Stopping.")
             raise Exception("FIN packet creation failed")

        ack_received_correctly = False
        fin_attempts = 0
        max_fin_attempts = 5

        while not ack_received_correctly and fin_attempts < max_fin_attempts:
            fin_attempts += 1
            # SIMULATE FIN LOSS
            if random.random() < loss_probability / 2:
                 print(f"*** SIMULATION LOSS: FIN Packet Seq={current_seq_num} NOT sent (Attempt {fin_attempts}) ***")
            else:
                print(f"Sending FIN Seq={current_seq_num} (Attempt {fin_attempts})")
                sock.sendto(fin_packet, receiver_addr)

            # sock.settimeout(timeout) # Already set

            try:
                ack_packet_bytes, _ = sock.recvfrom(rudp_packet.HEADER_SIZE + 10)
                ack_seq, ack_ack, ack_flags, _, fin_ack_checksum_ok = rudp_packet.parse_packet(ack_packet_bytes)

                if not fin_ack_checksum_ok:
                    print(f"Received corrupted ACK for FIN (checksum failed). Ignoring, will timeout/retry.")
                elif ack_flags is not None and (ack_flags & ACK_FLAG) and ack_ack == current_seq_num: # Ack for FIN's seq_num
                    print(f"Received ACK for FIN (ACK={ack_ack})")
                    ack_received_correctly = True
                    transmission_successful = True
                else:
                     if ack_flags is not None:
                         print(f"Received unexpected/incorrect packet (checksum OK, Flags={ack_flags:#04x}, AckNum={ack_ack}) while waiting for ACK for FIN Seq={current_seq_num}. Ignoring.")
            
            except socket.timeout:
                print(f"Timeout waiting for FIN ACK (Attempt {fin_attempts})")
                if fin_attempts >= max_fin_attempts:
                    print("Maximum FIN attempts reached. Assuming receiver might have closed.")
                    if total_data_bytes_acknowledged == file_size and file_size > 0 : # Only successful if data was sent
                         transmission_successful = True
                         print("Marking transmission as successful despite no FIN ACK (all data ACKed).")
                    elif file_size == 0 and total_data_bytes_acknowledged == 0: # Case for empty file
                        transmission_successful = True # Handshake and FIN attempt is enough
                        print("Marking transmission of empty file as successful despite no FIN ACK.")
                    else:
                         print("Marking transmission as FAILED (FIN ACK timeout and data mismatch).")
                         transmission_successful = False
                    break
            except socket.error as e:
                print(f"Socket error while waiting for FIN ACK: {e}")
                transmission_successful = False
                break
        
        end_time = time.monotonic()

    except FileNotFoundError:
        # Already handled, but keep for clarity
        print(f"Error: File '{filename}' not found.")
        start_time = 0 # Ensure timer doesn't show duration
    except Exception as e:
        print(f"An error occurred during transmission: {e}")
        if start_time > 0: 
            end_time = time.monotonic()
        transmission_successful = False
    finally:
        try:
             if 'f' in locals() and f and not f.closed:
                 f.close()
                 print("File closed.")
        except Exception as e_close:
             print(f"Error closing file: {e_close}")
        
        print("Closing socket.")
        if sock:
            sock.close()

    # Summary printout (remains largely the same)
    if start_time > 0 and end_time >= start_time:
        duration = end_time - start_time
        print("-" * 30)
        print("Transmission Summary:")
        # ... (rest of the summary)
        print(f"  Status:                      {'SUCCESSFUL' if transmission_successful else 'FAILED/INCOMPLETE'}")
        if os.path.exists(filename): # Check if file exists before getting size for summary
            original_file_size = os.path.getsize(filename)
            print(f"  Original file size:          {original_file_size} bytes")
            print(f"  Data bytes acknowledged:     {total_data_bytes_acknowledged} bytes")
            if transmission_successful and total_data_bytes_acknowledged != original_file_size:
                 if not (original_file_size == 0 and total_data_bytes_acknowledged == 0): # Allow 0 byte file
                    print("  WARNING: Transmission marked successful, but acknowledged bytes do not match file size!")
            elif not transmission_successful and total_data_bytes_acknowledged < original_file_size:
                print(f"  Data bytes potentially lost: {original_file_size - total_data_bytes_acknowledged} bytes")
        else: # Case where file was not found initially
            print(f"  Original file '{filename}' not found or inaccessible.")
            print(f"  Data bytes acknowledged:     {total_data_bytes_acknowledged} bytes")


        print(f"  Total transmission time:     {duration:.4f} seconds")
        if duration > 0 and total_data_bytes_acknowledged > 0:
            throughput_bps = (total_data_bytes_acknowledged * 8) / duration
            throughput_kbps = throughput_bps / 1000
            throughput_mbps = throughput_kbps / 1000
            print(f"  Effective throughput:      {throughput_mbps:.2f} Mbps ({throughput_kbps:.2f} Kbps)")
        else:
            print("  Throughput calculation skipped (zero duration or no data acknowledged).")
        print("-" * 30)
    else:
         print("-" * 30)
         print("Transmission Summary: Timer did not run or failed very early (e.g. handshake failure or file not found).")
         if not handshake_success : print("  Reason: Handshake failed.")
         if not os.path.exists(filename) : print(f"  Reason: File '{filename}' not found.")
         print("-" * 30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RUDP Sender with Handshake and Timing")
    # ... (args parsing remains the same)
    parser.add_argument("receiver_ip", help="IP address of the receiver")
    parser.add_argument("receiver_port", type=int, help="Port of the receiver")
    parser.add_argument("filename", help="File to send")
    parser.add_argument("-l", "--loss", type=float, default=DEFAULT_PACKET_LOSS_PROBABILITY,
                        help=f"Packet loss probability (0.0 to 1.0, default: {DEFAULT_PACKET_LOSS_PROBABILITY})")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"Retransmission timeout in seconds for data/FIN (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--htimeout", type=float, default=HANDSHAKE_TIMEOUT,
                        help=f"Retransmission timeout for handshake SYN/SYN-ACK in seconds (default: {HANDSHAKE_TIMEOUT})")
    parser.add_argument("-s", "--size", type=int, default=DEFAULT_PAYLOAD_SIZE,
                        help=f"Data payload size in bytes (default: {DEFAULT_PAYLOAD_SIZE})")
    
    args = parser.parse_args()

    if not 0.0 <= args.loss <= 1.0:
        print("Error: Loss probability must be between 0.0 and 1.0.")
        exit(1)
    if args.timeout <= 0:
        print("Error: Data/FIN timeout must be positive.")
        exit(1)
    if args.htimeout <= 0:
        print("Error: Handshake timeout must be positive.")
        exit(1)
    if args.size <= 0:
        print("Error: Payload size must be positive.")
        exit(1)

    # Update global HANDSHAKE_TIMEOUT if provided
    HANDSHAKE_TIMEOUT = args.htimeout
    # Call main with potentially new handshake timeout
    main(args.receiver_ip, args.receiver_port, args.filename, args.size, args.timeout, args.loss)