package grpc

import (
	"Threshold/pkg/proto/pb"
	"Threshold/server/admin"
	"context"
	"encoding/json"
)

func (h *Handler) SetDeviceAuthMode(ctx context.Context, r *pb.SetDeviceAuthModeRequest) (*pb.SetDeviceAuthModeResponse, error) {
	if err := h.validateAdminToken(r.Token); err != nil {
		return &pb.SetDeviceAuthModeResponse{Reason: err.Error()}, nil
	}
	if r.DeviceUuid == "" || (r.AuthMode != "mtls" && r.AuthMode != "dynamic_key") {
		return &pb.SetDeviceAuthModeResponse{Reason: "UUID and valid auth mode required"}, nil
	}
	var err error
	if h.cluster != nil {
		var version uint64
		version, err = h.cluster.Version("device_auth", r.DeviceUuid)
		if err == nil {
			raw, _ := json.Marshal(admin.DeviceAuthRecord{UUID: r.DeviceUuid, AuthMode: r.AuthMode})
			err = h.cluster.Mutate(ctx, "device_auth", r.DeviceUuid, version, raw, false)
		}
	} else {
		err = h.AdminStore.SetDeviceAuthMode(r.DeviceUuid, r.AuthMode)
	}
	if err != nil {
		return &pb.SetDeviceAuthModeResponse{Reason: err.Error()}, nil
	}
	return &pb.SetDeviceAuthModeResponse{Success: true}, nil
}
func (h *Handler) GetDeviceAuthMode(ctx context.Context, r *pb.GetDeviceAuthModeRequest) (*pb.GetDeviceAuthModeResponse, error) {
	if err := h.validateAdminToken(r.Token); err != nil {
		return nil, err
	}
	return &pb.GetDeviceAuthModeResponse{DeviceUuid: r.DeviceUuid, AuthMode: h.AdminStore.GetDeviceAuthMode(r.DeviceUuid)}, nil
}
func (h *Handler) ListDeviceAuthModes(ctx context.Context, r *pb.ListDeviceAuthModesRequest) (*pb.ListDeviceAuthModesResponse, error) {
	if err := h.validateAdminToken(r.Token); err != nil {
		return nil, err
	}
	out := &pb.ListDeviceAuthModesResponse{}
	for _, entry := range h.AdminStore.ListDeviceAuthModes() {
		out.Devices = append(out.Devices, &pb.DeviceAuthModeInfo{DeviceUuid: entry.UUID, AuthMode: entry.AuthMode})
	}
	return out, nil
}
