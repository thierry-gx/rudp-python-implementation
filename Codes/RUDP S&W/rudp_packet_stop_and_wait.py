import struct

# RUDP Header Format
# - Sequence Number (SeqNum): unsigned int (I) = 4 bytes
# - Acknowledgment Number (AckNum): unsigned int (I) = 4 bytes
# - Flags: unsigned char (B) = 1 byte
# - Checksum: unsigned short (H) = 2 bytes
# Struct Format: '!IIBH' (Network Order !, Unsigned Int, Unsigned Int, Unsigned Char, Unsigned Short)
HEADER_FORMAT = '!IIBH' # Added 'H' for checksum
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# RUDP Flags
SYN_FLAG = 0x01
ACK_FLAG = 0x02
FIN_FLAG = 0x04
DAT_FLAG = 0x08 # Flag to indicate data packet

# Checksum Calculation Function
def calculate_checksum(data_bytes: bytes) -> int:
    """
    Calculates the 16-bit one's complement checksum for the given data bytes.
    This is a simplified version of the Internet Checksum.
    """
    s = 0
    # Make data_bytes even length for checksum calculation
    data_to_sum = data_bytes
    if len(data_to_sum) % 2 == 1:
        data_to_sum += b'\0' # Pad with a null byte if odd length

    # Sum 16-bit words
    for i in range(0, len(data_to_sum), 2):
        w = (data_to_sum[i] << 8) + data_to_sum[i+1]
        s += w
        # Add carry back into sum
        s = (s & 0xffff) + (s >> 16) # Add high 16 bits of sum to low 16 bits

    # One final carry check
    s = (s & 0xffff) + (s >> 16)

    # Return one's complement
    return ~s & 0xffff

# Packet Helper Functions

def create_packet(seq_num, ack_num, flags, data=b''):
    """
    Creates a complete RUDP packet (header + data) as a bytes object,
    including the checksum.

    Args:
        seq_num (int): Sequence number.
        ack_num (int): Acknowledgment number.
        flags (int): Packet flags (combination of SYN_FLAG, ACK_FLAG, etc.).
        data (bytes, optional): Packet payload. Defaults to b''.

    Returns:
        bytes: The complete RUDP packet ready for sending.
               Returns None if packing fails.
    """
    try:
        # First, pack header with checksum field as 0 to calculate checksum
        header_no_checksum = struct.pack('!IIBH', seq_num, ack_num, flags, 0)
        packet_for_checksumming = header_no_checksum + data
        
        checksum = calculate_checksum(packet_for_checksumming)
        
        # Now, pack the header with the actual checksum
        header_with_checksum = struct.pack(HEADER_FORMAT, seq_num, ack_num, flags, checksum)
        return header_with_checksum + data
    except struct.error as e:
        print(f"Error during packet creation (pack): {e}")
        return None

def parse_packet(packet_bytes):
    """
    Extracts header and data from a received RUDP packet (bytes object)
    and verifies its checksum.

    Args:
        packet_bytes (bytes): The bytes received from the socket.

    Returns:
        tuple: A tuple containing (seq_num, ack_num, flags, data, checksum_ok).
               Returns (None, None, None, None, False) if the packet is malformed,
               too short, or checksum verification fails.
    """
    checksum_ok = False # Default to False
    if not isinstance(packet_bytes, bytes):
         print(f"Error parse_packet: input is not bytes ({type(packet_bytes)})")
         return None, None, None, None, checksum_ok

    if len(packet_bytes) < HEADER_SIZE:
        # print(f"Error parse_packet: Packet too short ({len(packet_bytes)} bytes), requires at least {HEADER_SIZE} for header.")
        return None, None, None, None, checksum_ok

    header = packet_bytes[:HEADER_SIZE]
    data = packet_bytes[HEADER_SIZE:]

    try:
        seq_num, ack_num, flags, received_checksum = struct.unpack(HEADER_FORMAT, header)
    except struct.error as e:
        print(f"Error during packet parsing (unpack): {e}. Received header: {header!r}")
        return None, None, None, None, checksum_ok # Return False for checksum_ok

    # Verify checksum:
    # Create a temporary header with checksum field as 0 for recalculation
    header_for_recalc = struct.pack('!IIBH', seq_num, ack_num, flags, 0)
    packet_to_verify = header_for_recalc + data
    calculated_checksum = calculate_checksum(packet_to_verify)

    if calculated_checksum == received_checksum:
        checksum_ok = True
    else:
        pass

    return seq_num, ack_num, flags, data, checksum_ok