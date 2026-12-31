"""Settings shared by the server and the benchmark."""

FEATURES = ("packets_per_s", "bytes_out_per_s", "connections")

# Smallest spread assumed on the log scale, so small swings are not anomalies.
MIN_STD = {"packets_per_s": 1.0, "bytes_out_per_s": 1.2, "connections": 0.5}
