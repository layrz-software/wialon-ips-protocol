package wialonips

import "time"

// StreamType selects the video stream.
type StreamType int

const (
	// StreamMain is the main stream (highest quality).
	StreamMain StreamType = 0
	// StreamSecondary is the secondary stream (low quality).
	StreamSecondary StreamType = 1
)

// Video encodings (the "encode" field of LV, PB and VF).
const (
	// EncodingH264 is video encoding 0 (h264); 0-10 are video encodings.
	EncodingH264 = 0
	// EncodingADPCM is sound encoding 11 (apdcm); 11-20 are sound encodings.
	EncodingADPCM = 11
)

// ContainerMP4 is the media container 0 (mp4) of the VF packet.
const ContainerMP4 = 0

// QueryLiveStream is the QLV command: the device must connect to HostIP and
// send LiveStream packets.
type QueryLiveStream struct {
	HostIP  string
	Channel int
	Stream  StreamType
}

// LiveStream is the LV packet carrying live video or audio data.
type LiveStream struct {
	// Time is the frame time (UTC, second resolution).
	Time     time.Time
	Channel  int
	Encoding int
	// Data is the binary payload (dataLen is derived from it).
	Data []byte
}

// QueryPlayback is the QPB command requesting a playback from Time.
type QueryPlayback struct {
	HostIP  string
	Time    time.Time
	Channel int
	Stream  StreamType
}

// Playback is the PB packet carrying playback data.
type Playback struct {
	Time     time.Time
	Channel  int
	Encoding int
	Data     []byte
}

// StopVideo is the QVS command stopping a live stream or playback.
type StopVideo struct {
	// Time is the start time of the video request.
	Time    time.Time
	Channel int
	Stream  StreamType
}

// StopVideoReply is the VS packet answering QVS.
type StopVideoReply struct {
	Channel int
	// Code is one of the VideoStop... codes.
	Code Code
}

// QueryVideoFile is the QVF command requesting a video file.
type QueryVideoFile struct {
	HostIP string
	Time   time.Time
	// Duration is the requested duration (whole seconds).
	Duration time.Duration
	Channel  int
	Stream   StreamType
}

// VideoFile is the VF packet carrying a video file. When the device only has
// the file from a later time, Time and Duration report the actual values.
type VideoFile struct {
	Time      time.Time
	Duration  time.Duration
	Channel   int
	Container int
	Encoding  int
	Data      []byte
}

// QueryTimeline is the QTM command requesting the list of stored video files.
type QueryTimeline struct {
	Start    time.Time
	End      time.Time
	Channels []int
}

// Timeline is the TM packet listing video files. File names have the form
// DDMMYYHHMMSS_{duration in seconds}_{channel}.{format}, for example
// "010521102256_15_1.mp4".
type Timeline struct {
	// Seq is the number of files in this packet at the moment ("seqNum").
	Seq int
	// Count is the total number of files to be transferred.
	Count int
	Files []string
}

// Type returns TypeQueryLiveStream.
func (QueryLiveStream) Type() Type { return TypeQueryLiveStream }

// Type returns TypeLiveStream.
func (LiveStream) Type() Type { return TypeLiveStream }

// Type returns TypeQueryPlayback.
func (QueryPlayback) Type() Type { return TypeQueryPlayback }

// Type returns TypePlayback.
func (Playback) Type() Type { return TypePlayback }

// Type returns TypeStopVideo.
func (StopVideo) Type() Type { return TypeStopVideo }

// Type returns TypeStopVideoReply.
func (StopVideoReply) Type() Type { return TypeStopVideoReply }

// Type returns TypeQueryVideoFile.
func (QueryVideoFile) Type() Type { return TypeQueryVideoFile }

// Type returns TypeVideoFile.
func (VideoFile) Type() Type { return TypeVideoFile }

// Type returns TypeQueryTimeline.
func (QueryTimeline) Type() Type { return TypeQueryTimeline }

// Type returns TypeTimeline.
func (Timeline) Type() Type { return TypeTimeline }

func (QueryLiveStream) isPacket() {}
func (LiveStream) isPacket()      {}
func (QueryPlayback) isPacket()   {}
func (Playback) isPacket()        {}
func (StopVideo) isPacket()       {}
func (StopVideoReply) isPacket()  {}
func (QueryVideoFile) isPacket()  {}
func (VideoFile) isPacket()       {}
func (QueryTimeline) isPacket()   {}
func (Timeline) isPacket()        {}
