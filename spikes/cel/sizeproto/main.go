package main

import (
	"fmt"
	"os"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/structpb"
)

func main() {
	v, _ := structpb.NewValue(os.Args[0])
	b, _ := protojson.Marshal(v)
	t, _ := prototext.Marshal(v)
	fmt.Println(string(b), string(t), dynamicpb.NewMessage(v.ProtoReflect().Descriptor()))
}
