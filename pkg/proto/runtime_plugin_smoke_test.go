package proto_test

import (
	"testing"

	pb "Threshold/pkg/proto/pb"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestRuntimePluginV1Descriptor(t *testing.T) {
	service := pb.File_runtime_plugin_proto.Services().ByName("RuntimePlugin")
	if service == nil || service.Methods().Len() != 6 {
		t.Fatalf("RuntimePlugin descriptor missing or incomplete: %#v", service)
	}
	for _, method := range []string{"GetInfo", "Configure", "GetStatus", "Decide", "Commit", "Abort"} {
		if service.Methods().ByName(protoreflectName(method)) == nil {
			t.Fatalf("RuntimePlugin.%s is missing", method)
		}
	}
}

func protoreflectName(value string) protoreflect.Name { return protoreflect.Name(value) }
