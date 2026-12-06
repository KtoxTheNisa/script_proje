# Security Vulnerability & Patch Reference: bellek

### [CVE-2021-29590 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2021-29590 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
TfLiteStatus Eval(TfLiteContext* context, TfLiteNode* node) {
  OpContext op_context(context, node);
    switch (op_context.output->type) {
      case kTfLiteFloat32:
        TFLiteOperation<kernel_type, float, OpType>(context, node, op_context);
        break;
      case kTfLiteUInt8:
        TFLiteOperation<kernel_type, uint8_t, OpType>(context, node,
                                                      op_context);
        break;
      case kTfLiteInt8:
        TFLiteOperation<kernel_type, int8_t, OpType>(context, node, op_context);
        break;
      case kTfLiteInt32:
        TFLiteOperation<kernel_type, int32_t, OpType>(context, node,
                                                      op_context);
        break;
      case kTfLiteInt64:
        TFLiteOperation<kernel_type, int64_t, OpType>(context, node,
                                                      op_context);
        break;
      case kTfLiteInt16:
        TFLiteO
```
```c++
// [CVE-2021-29590 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
TfLiteStatus Eval(TfLiteContext* context, TfLiteNode* node) {
  OpContext op_context(context, node);
  if (NumElements(op_context.input1) == 0 ||
      NumElements(op_context.input2) == 0) {
    return kTfLiteOk;
  }
  switch (op_context.output->type) {
    case kTfLiteFloat32:
      TFLiteOperation<kernel_type, float, OpType>(context, node, op_context);
      break;
    case kTfLiteUInt8:
      TFLiteOperation<kernel_type, uint8_t, OpType>(context, node, op_context);
      break;
    case kTfLiteInt8:
      TFLiteOperation<kernel_type, int8_t,
```

---

### [CVE-2015-8629 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [CVE-2015-8629 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
bool_t xdr_nullstring(XDR *xdrs, char **objp)
{
     u_int size;
     if (xdrs->x_op == XDR_ENCODE) {
	  if (*objp == NULL)
	       size = 0;
	  else
	       size = strlen(*objp) + 1;
     }
     if (! xdr_u_int(xdrs, &size)) {
	  return FALSE;
	}
     switch (xdrs->x_op) {
     case XDR_DECODE:
	  if (size == 0) {
	       *objp = NULL;
	       return TRUE;
	  } else if (*objp == NULL) {
	       *objp = (char *) mem_alloc(size);
	       if (*objp == NULL) {
		    errno = ENOMEM;
		    return FALSE;
	       }
	  }
	  return (xdr_opaque(xdrs, *objp, size));
     case XDR_ENCODE:
	  if (size != 0)
	       return (xdr_opaque(xdrs, *objp, size));
	  return TRUE;
     case XDR_FREE:
	  if (*objp != NULL)
	       mem_free(*objp, size);
	  *objp = NULL;
	  return TRUE;
     }
     return FALSE;
}
```
```c
// [CVE-2015-8629 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
bool_t xdr_nullstring(XDR *xdrs, char **objp)
{
     u_int size;
     if (xdrs->x_op == XDR_ENCODE) {
	  if (*objp == NULL)
	       size = 0;
	  else
	       size = strlen(*objp) + 1;
     }
     if (! xdr_u_int(xdrs, &size)) {
	  return FALSE;
	}
     switch (xdrs->x_op) {
     case XDR_DECODE:
	  if (size == 0) {
	       *objp = NULL;
	       return TRUE;
	  } else if (*objp == NULL) {
	       *objp = (char *) mem_alloc(size);
	       if (*objp == NULL) {
		    errno = ENOMEM;
		    return FALSE;
	       }
	  }
	  if (!xdr_opaque(xdrs, *objp,
```

---

### [MITRE-0014 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [MITRE-0014 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
int main(int argc, char **argv){
                     char Filename[256];char Pattern[32];
                        ...
                        strncpy(Filename, argv[1], sizeof(Filename));
                        strncpy(Pattern, argv[2], sizeof(Pattern));
                        printf("Searching file: %s for the pattern: %s\n", Filename, Pattern);Scan_File(Filename, Pattern);}
```
```c
// [MITRE-0014 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
strncpy(Filename, argv[2], sizeof(Filename)-1);Filename[255]='\0';
                     strncpy(Pattern, argv[3], sizeof(Pattern)-1);Pattern[31]='\0';
```

---

### [CVE-2020-1893 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2020-1893 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static bool TryParse(const char* inp, int length,
                       TypedValue* buf, Variant& out,
                       JSONContainerType container_type, bool is_tsimplejson) {
    SimpleParser parser(inp, length, buf, container_type, is_tsimplejson);
    bool ok = parser.parseValue();
    parser.skipSpace();
    if (!ok || parser.p != inp + length) {
      tvDecRefRange(buf, parser.top);
      return false;
    }
    out = Variant::attach(*--parser.top);
    return true;
  }
```
```c++
// [CVE-2020-1893 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static bool TryParse(const char* inp, int length,
                       TypedValue* buf, Variant& out,
                       JSONContainerType container_type, bool is_tsimplejson) {
    SimpleParser parser(inp, length, buf, container_type, is_tsimplejson);
    bool ok = parser.parseValue();
    if (!ok ||
        (parser.skipSpace(), parser.p != inp + length)) {
      tvDecRefRange(buf, parser.top);
      return false;
    }
    out = Variant::attach(*--parser.top);
    return true;
  }
```

---

### [CVE-2017-6347 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [CVE-2017-6347 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static void ip_cmsg_recv_checksum(struct msghdr *msg, struct sk_buff *skb,
				  int tlen, int offset)
{
	__wsum csum = skb->csum;
	if (skb->ip_summed != CHECKSUM_COMPLETE)
		return;
	if (offset != 0)
		csum = csum_sub(csum,
				csum_partial(skb_transport_header(skb) + tlen,
					     offset, 0));
	put_cmsg(msg, SOL_IP, IP_CHECKSUM, sizeof(__wsum), &csum);
}
```
```c
// [CVE-2017-6347 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static void ip_cmsg_recv_checksum(struct msghdr *msg, struct sk_buff *skb,
				  int tlen, int offset)
{
	__wsum csum = skb->csum;
	if (skb->ip_summed != CHECKSUM_COMPLETE)
		return;
	if (offset != 0) {
		int tend_off = skb_transport_offset(skb) + tlen;
		csum = csum_sub(csum, skb_checksum(skb, tend_off, offset, 0));
	}
	put_cmsg(msg, SOL_IP, IP_CHECKSUM, sizeof(__wsum), &csum);
}
```

---

### [CVE-2020-1888 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2020-1888 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
bool handleBackslash(signed char& out) {
    char ch = *p++;
    switch (ch) {
      case 0: return false;
      case '"': out = ch; return true;
      case '\\': out = ch; return true;
      case '/': out = ch; return true;
      case 'b': out = '\b'; return true;
      case 'f': out = '\f'; return true;
      case 'n': out = '\n'; return true;
      case 'r': out = '\r'; return true;
      case 't': out = '\t'; return true;
      case 'u': {
        if (UNLIKELY(is_tsimplejson)) {
          auto const ch1 = *p++;
          auto const ch2 = *p++;
          auto const dch3 = dehexchar(*p++);
          auto const dch4 = dehexchar(*p++);
          if (UNLIKELY(ch1 != '0' || ch2 != '0' || dch3 < 0 || dch4 < 0)) {
            return false;
          }
          out = (dch3 << 4) | dch4;
          return true;
        } else {
          uint16_t u16cp = 0;
          for (int i = 0; i < 4; i++) {
            auto const hexv = dehexchar(*p++);
```
```c++
// [CVE-2020-1888 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
bool handleBackslash(signed char& out) {
    char ch = *p++;
    switch (ch) {
      case 0: return false;
      case '"': out = ch; return true;
      case '\\': out = ch; return true;
      case '/': out = ch; return true;
      case 'b': out = '\b'; return true;
      case 'f': out = '\f'; return true;
      case 'n': out = '\n'; return true;
      case 'r': out = '\r'; return true;
      case 't': out = '\t'; return true;
      case 'u': {
        if (UNLIKELY(is_tsimplejson)) {
          auto const ch1 = *p++;
          if (UNLIKELY(ch1 !=
```

---

### [CVE-2017-16645 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [CVE-2017-16645 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static const struct usb_cdc_union_desc *
ims_pcu_get_cdc_union_desc(struct usb_interface *intf)
{
	const void *buf = intf->altsetting->extra;
	size_t buflen = intf->altsetting->extralen;
	struct usb_cdc_union_desc *union_desc;
	if (!buf) {
		dev_err(&intf->dev, "Missing descriptor data\n");
		return NULL;
	}
	if (!buflen) {
		dev_err(&intf->dev, "Zero length descriptor\n");
		return NULL;
	}
	while (buflen > 0) {
		union_desc = (struct usb_cdc_union_desc *)buf;
		if (union_desc->bDescriptorType == USB_DT_CS_INTERFACE &&
		    union_desc->bDescriptorSubType == USB_CDC_UNION_TYPE) {
			dev_dbg(&intf->dev, "Found union header\n");
			return union_desc;
		}
		buflen -= union_desc->bLength;
		buf += union_desc->bLength;
	}
	dev_err(&intf->dev, "Missing CDC union descriptor\n");
	return NULL;
```
```c
// [CVE-2017-16645 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static const struct usb_cdc_union_desc *
ims_pcu_get_cdc_union_desc(struct usb_interface *intf)
{
	const void *buf = intf->altsetting->extra;
	size_t buflen = intf->altsetting->extralen;
	struct usb_cdc_union_desc *union_desc;
	if (!buf) {
		dev_err(&intf->dev, "Missing descriptor data\n");
		return NULL;
	}
	if (!buflen) {
		dev_err(&intf->dev, "Zero length descriptor\n");
		return NULL;
	}
	while (buflen >= sizeof(*union_desc)) {
		union_desc = (struct usb_cdc_union_desc *)buf;
		if (union_desc->bLength > buflen) {
			dev_err(&intf->dev, "Too
```

---

### [CVE-2018-12321 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2018-12321 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static int java_switch_op(RAnal *anal, RAnalOp *op, ut64 addr, const ut8 *data, int len) {
	ut8 op_byte = data[0];
	ut64 offset = addr - java_get_method_start ();
	ut8 pos = (offset+1)%4 ? 1 + 4 - (offset+1)%4 : 1;
	if (op_byte == 0xaa) {
		if (pos + 8 > len) {
			return op->size;
		}
		int min_val = (ut32)(UINT (data, pos + 4)),
			max_val = (ut32)(UINT (data, pos + 8));
		ut32 default_loc = (ut32) (UINT (data, pos)), cur_case = 0;
		op->switch_op = r_anal_switch_op_new (addr, min_val, default_loc);
		RAnalCaseOp *caseop = NULL;
		pos += 12;
		if (max_val > min_val && ((max_val - min_val)<(UT16_MAX/4))) {
			for (cur_case = 0; cur_case <= max_val - min_val; pos += 4, cur_case++) {
				if (pos + 4 >= len) {
					break;
				}
				int offset = (int)(ut32)(R_BIN_JAVA_UINT (data, pos));
				caseop = r_anal_switch_op_add_case (op->switch_op,
					addr + pos, cur_case + min_val, addr + offset);
				if (caseop) {
					caseop->bb_ref_to = addr+
```
```c++
// [CVE-2018-12321 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static int java_switch_op(RAnal *anal, RAnalOp *op, ut64 addr, const ut8 *data, int len) {
	ut8 op_byte = data[0];
	ut64 offset = addr - java_get_method_start ();
	ut8 pos = (offset+1)%4 ? 1 + 4 - (offset+1)%4 : 1;
	if (op_byte == 0xaa) {
		if (pos + 8 + 8 > len) {
			return op->size;
		}
		const int min_val = (ut32)(UINT (data, pos + 4));
		const int max_val = (ut32)(UINT (data, pos + 8));
		ut32 default_loc = (ut32) (UINT (data, pos)), cur_case = 0;
		op->switch_op = r_anal_switch_op_new (addr, min_val, default_loc);
		RAnalCaseOp *caseop = N
```

---

### [CVE-2017-9074 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [CVE-2017-9074 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
int ip6_find_1stfragopt(struct sk_buff *skb, u8 **nexthdr)
{
	u16 offset = sizeof(struct ipv6hdr);
	struct ipv6_opt_hdr *exthdr =
				(struct ipv6_opt_hdr *)(ipv6_hdr(skb) + 1);
	unsigned int packet_len = skb_tail_pointer(skb) -
		skb_network_header(skb);
	int found_rhdr = 0;
	*nexthdr = &ipv6_hdr(skb)->nexthdr;
	while (offset + 1 <= packet_len) {
		switch (**nexthdr) {
		case NEXTHDR_HOP:
			break;
		case NEXTHDR_ROUTING:
			found_rhdr = 1;
			break;
		case NEXTHDR_DEST:
			if (ipv6_find_tlv(skb, offset, IPV6_TLV_HAO) >= 0)
				break;
#endif
			if (found_rhdr)
				return offset;
			break;
		default:
			return offset;
		}
		offset += ipv6_optlen(exthdr);
		*nexthdr = &exthdr->nexthdr;
		exthdr = (struct ipv6_opt_hdr *)(skb_network_header(skb) +
						 offset);
	}
	return offset;
}
```
```c
// [CVE-2017-9074 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
int ip6_find_1stfragopt(struct sk_buff *skb, u8 **nexthdr)
{
	u16 offset = sizeof(struct ipv6hdr);
	unsigned int packet_len = skb_tail_pointer(skb) -
		skb_network_header(skb);
	int found_rhdr = 0;
	*nexthdr = &ipv6_hdr(skb)->nexthdr;
	while (offset <= packet_len) {
		struct ipv6_opt_hdr *exthdr;
		switch (**nexthdr) {
		case NEXTHDR_HOP:
			break;
		case NEXTHDR_ROUTING:
			found_rhdr = 1;
			break;
		case NEXTHDR_DEST:
			if (ipv6_find_tlv(skb, offset, IPV6_TLV_HAO) >= 0)
				break;
#endif
			if (found_rhdr)
				return offset;
			break;
		def
```

---

### [CVE-2020-26267 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2020-26267 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
explicit DataFormatDimMapOp(OpKernelConstruction* context)
      : OpKernel(context) {
    string src_format;
    OP_REQUIRES_OK(context, context->GetAttr("src_format", &src_format));
    string dst_format;
    OP_REQUIRES_OK(context, context->GetAttr("dst_format", &dst_format));
    OP_REQUIRES(context, src_format.size() == 4 || src_format.size() == 5,
                errors::InvalidArgument(strings::StrCat(
                    "Source format must of length 4 or 5, received "
                    "src_format = ",
                    src_format)));
    OP_REQUIRES(
        context, dst_format.size() == 4 || dst_format.size() == 5,
        errors::InvalidArgument(strings::StrCat(
            "Destination format must of length 4 or 5, received dst_format = ",
            dst_format)));
    dst_idx_ = Tensor(DT_INT32, {static_cast<int64>(src_format.size())});
    for (int i = 0; i < src_format.size(); ++i) {
      for (int j = 0; j < dst_fo
```
```c++
// [CVE-2020-26267 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
explicit DataFormatDimMapOp(OpKernelConstruction* context)
      : OpKernel(context) {
    string src_format;
    OP_REQUIRES_OK(context, context->GetAttr("src_format", &src_format));
    string dst_format;
    OP_REQUIRES_OK(context, context->GetAttr("dst_format", &dst_format));
    OP_REQUIRES(context, src_format.size() == 4 || src_format.size() == 5,
                errors::InvalidArgument(
                    "Source format must be of length 4 or 5, received "
                    "src_format = ",
                    src_format));
    OP_REQ
```

---

### [CVE-2019-11925 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2019-11925 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static void exif_process_APP12(image_info_type *ImageInfo,
                               char *buffer, size_t length) {
  size_t l1, l2=0;
  if ((l1 = php_strnlen(buffer+2, length-2)) > 0) {
    exif_iif_add_tag(ImageInfo, SECTION_APP12, "Company",
                     TAG_NONE, TAG_FMT_STRING, l1, buffer+2);
    if (length > 2+l1+1) {
      l2 = php_strnlen(buffer+2+l1+1, length-2-l1+1);
      exif_iif_add_tag(ImageInfo, SECTION_APP12, "Info",
                       TAG_NONE, TAG_FMT_STRING, l2, buffer+2+l1+1);
    }
  }
}
```
```c++
// [CVE-2019-11925 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static void exif_process_APP12(image_info_type *ImageInfo,
                               char *buffer, size_t length) {
  size_t l1, l2=0;
  if ((l1 = php_strnlen(buffer+2, length-2)) > 0) {
    exif_iif_add_tag(ImageInfo, SECTION_APP12, "Company",
                     TAG_NONE, TAG_FMT_STRING, l1, buffer+2);
    if (length > 2+l1+1) {
      l2 = php_strnlen(buffer+2+l1+1, length-2-l1-1);
      exif_iif_add_tag(ImageInfo, SECTION_APP12, "Info",
                       TAG_NONE, TAG_FMT_STRING, l2, buffer+2+l1+1);
    }
  }
}
```

---

### [CVE-2021-29551 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2021-29551 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
void ValidateInputTensors(OpKernelContext* ctx, const Tensor& in0,
                            const Tensor& in1) override {
    OP_REQUIRES(
        ctx, in0.dims() >= 2,
        errors::InvalidArgument("In[0] ndims must be >= 2: ", in0.dims()));
    OP_REQUIRES(
        ctx, in1.dims() >= 2,
        errors::InvalidArgument("In[0] ndims must be >= 2: ", in1.dims()));
  }
```
```c++
// [CVE-2021-29551 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
void ValidateInputTensors(OpKernelContext* ctx, const Tensor& in0,
                            const Tensor& in1) override {
    const auto in0_num_dims = in0.dims();
    OP_REQUIRES(
        ctx, in0_num_dims >= 2,
        errors::InvalidArgument("In[0] ndims must be >= 2: ", in0_num_dims));
    const auto in1_num_dims = in1.dims();
    OP_REQUIRES(
        ctx, in1_num_dims >= 2,
        errors::InvalidArgument("In[1] ndims must be >= 2: ", in1_num_dims));
    const auto in0_last_dim = in0.dim_size(in0_num_dims - 1);
    const auto in0_prev_d
```

---

### [MITRE-0013 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [MITRE-0013 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
int processMessageFromSocket(int socket) {
		   int success = -1;
                   char buffer[BUFFER_SIZE];
		   char message[MESSAGE_SIZE];
		   if (getMessage(socket, buffer, BUFFER_SIZE) > 0) {
		     ExMessage *msg = recastBuffer(buffer);
                     int index;
		     for (index = 0; index < msg->msgLength; index++) {
		       message[index] = msg->msgBody[index];
		     }
		     message[index] = '\0';
		     success = processMessage(message);
		   }
		   return success;
		 }
```

---

### [CVE-2017-13053 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2017-13053 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
decode_rt_routing_info(netdissect_options *ndo,
                       const u_char *pptr, char *buf, u_int buflen)
{
	uint8_t route_target[8];
	u_int plen;
	ND_TCHECK(pptr[0]);
	plen = pptr[0];
	if (0 == plen) {
		snprintf(buf, buflen, "default route target");
		return 1;
	}
	if (32 > plen)
		return -1;
        plen-=32;
	if (64 < plen)
		return -1;
	memset(&route_target, 0, sizeof(route_target));
	ND_TCHECK2(pptr[1], (plen + 7) / 8);
	memcpy(&route_target, &pptr[1], (plen + 7) / 8);
	if (plen % 8) {
		((u_char *)&route_target)[(plen + 7) / 8 - 1] &=
			((0xff00 >> (plen % 8)) & 0xff);
	}
	snprintf(buf, buflen, "origin AS: %s, route target %s",
	    as_printf(ndo, astostr, sizeof(astostr), EXTRACT_32BITS(pptr+1)),
	    bgp_vpn_rd_print(ndo, (u_char *)&route_target));
	return 5 + (plen + 7) / 8;
trunc:
	return -2;
}
```
```c++
// [CVE-2017-13053 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
decode_rt_routing_info(netdissect_options *ndo,
                       const u_char *pptr, char *buf, u_int buflen)
{
	uint8_t route_target[8];
	u_int plen;
	char asbuf[sizeof(astostr)];
	ND_TCHECK(pptr[0]);
	plen = pptr[0];
	if (0 == plen) {
		snprintf(buf, buflen, "default route target");
		return 1;
	}
	if (32 > plen)
		return -1;
	ND_TCHECK_32BITS(pptr + 1);
	as_printf(ndo, asbuf, sizeof(asbuf), EXTRACT_32BITS(pptr + 1));
        plen-=32;
	if (64 < plen)
		return -1;
	memset(&route_target, 0, sizeof(route_target));
	ND_TCHECK2(pptr[5], (pl
```

---

### [CVE-2014-8483 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2014-8483 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
QByteArray Cipher::blowfishECB(QByteArray cipherText, bool direction)
{
    QCA::Initializer init;
    QByteArray temp = cipherText;
    if (direction)
    {
        while ((temp.length() % 8) != 0) temp.append('\0');
    }
    else
    {
        temp = b64ToByte(temp);
        while ((temp.length() % 8) != 0) temp.append('\0');
    }
    QCA::Direction dir = (direction) ? QCA::Encode : QCA::Decode;
    QCA::Cipher cipher(m_type, QCA::Cipher::ECB, QCA::Cipher::NoPadding, dir, m_key);
    QByteArray temp2 = cipher.update(QCA::MemoryRegion(temp)).toByteArray();
    temp2 += cipher.final().toByteArray();
    if (!cipher.ok())
        return cipherText;
    if (direction)
        temp2 = byteToB64(temp2);
    return temp2;
}
```
```c++
// [CVE-2014-8483 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
QByteArray Cipher::blowfishECB(QByteArray cipherText, bool direction)
{
    QCA::Initializer init;
    QByteArray temp = cipherText;
    if (direction)
    {
        while ((temp.length() % 8) != 0) temp.append('\0');
    }
    else
    {
        if ((temp.length() % 12) != 0)
            return cipherText;
        temp = b64ToByte(temp);
        while ((temp.length() % 8) != 0) temp.append('\0');
    }
    QCA::Direction dir = (direction) ? QCA::Encode : QCA::Decode;
    QCA::Cipher cipher(m_type, QCA::Cipher::ECB, QCA::Cipher::NoPadding, dir,
```

---

### [CVE-2020-8942 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2020-8942 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
ssize_t enc_untrusted_read(int fd, void *buf, size_t count) {
  return static_cast<ssize_t>(EnsureInitializedAndDispatchSyscall(
      asylo::system_call::kSYS_read, fd, buf, count));
}
```
```c++
// [CVE-2020-8942 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
ssize_t enc_untrusted_read(int fd, void *buf, size_t count) {
  ssize_t ret = static_cast<ssize_t>(EnsureInitializedAndDispatchSyscall(
      asylo::system_call::kSYS_read, fd, buf, count));
  if (ret != -1 && ret > count) {
    ::asylo::primitives::TrustedPrimitives::BestEffortAbort(
        "enc_untrusted_read: read result exceeds requested");
  }
  return ret;
}
```

---

### [CVE-2018-6340 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2018-6340 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static Array HHVM_METHOD(Memcache, getextendedstats,
                         const String&    ,
                         int    , int    ) {
  auto data = Native::data<MemcacheData>(this_);
  memcached_return_t ret;
  memcached_stat_st *stats;
  stats = memcached_stat(&data->m_memcache, nullptr, &ret);
  if (ret != MEMCACHED_SUCCESS) {
    return Array();
  }
  int server_count = memcached_server_count(&data->m_memcache);
  Array return_val;
  for (int server_id = 0; server_id < server_count; server_id++) {
    memcached_stat_st *stat;
    char stats_key[30] = {0};
    size_t key_len;
    LMCD_SERVER_POSITION_INSTANCE_TYPE instance =
      memcached_server_instance_by_position(&data->m_memcache, server_id);
    const char *hostname = LMCD_SERVER_HOSTNAME(instance);
    in_port_t port = LMCD_SERVER_PORT(instance);
    stat = stats + server_id;
    Array server_stats = memcache_build_stats(&data->m_memcache, stat, &ret);
    if (ret != M
```
```c++
// [CVE-2018-6340 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static Array HHVM_METHOD(Memcache, getextendedstats,
                         const String&    ,
                         int    , int    ) {
  auto data = Native::data<MemcacheData>(this_);
  memcached_return_t ret;
  memcached_stat_st *stats;
  stats = memcached_stat(&data->m_memcache, nullptr, &ret);
  if (ret != MEMCACHED_SUCCESS) {
    return Array();
  }
  int server_count = memcached_server_count(&data->m_memcache);
  Array return_val;
  for (int server_id = 0; server_id < server_count; server_id++) {
    memcached_stat_st *stat;
    LMC
```

---

### [CVE-2016-9777 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [CVE-2016-9777 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static void rtc_irq_eoi_tracking_reset(struct kvm_ioapic *ioapic)
{
	ioapic->rtc_status.pending_eoi = 0;
	bitmap_zero(ioapic->rtc_status.dest_map.map, KVM_MAX_VCPUS);
}
```
```c
// [CVE-2016-9777 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static void rtc_irq_eoi_tracking_reset(struct kvm_ioapic *ioapic)
{
	ioapic->rtc_status.pending_eoi = 0;
	bitmap_zero(ioapic->rtc_status.dest_map.map, KVM_MAX_VCPU_ID);
}
```

---

### [CVE-2017-7277 | Language: C | CWE-125 (Out-of-bounds Read)]
```c
// [CVE-2017-7277 | Language: C | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
void __sock_recv_timestamp(struct msghdr *msg, struct sock *sk,
	struct sk_buff *skb)
{
	int need_software_tstamp = sock_flag(sk, SOCK_RCVTSTAMP);
	struct scm_timestamping tss;
	int empty = 1;
	struct skb_shared_hwtstamps *shhwtstamps =
		skb_hwtstamps(skb);
	if (need_software_tstamp && skb->tstamp == 0)
		__net_timestamp(skb);
	if (need_software_tstamp) {
		if (!sock_flag(sk, SOCK_RCVTSTAMPNS)) {
			struct timeval tv;
			skb_get_timestamp(skb, &tv);
			put_cmsg(msg, SOL_SOCKET, SCM_TIMESTAMP,
				 sizeof(tv), &tv);
		} else {
			struct timespec ts;
			skb_get_timestampns(skb, &ts);
			put_cmsg(msg, SOL_SOCKET, SCM_TIMESTAMPNS,
				 sizeof(ts), &ts);
		}
	}
	memset(&tss, 0, sizeof(tss));
	if ((sk->sk_tsflags & SOF_TIMESTAMPING_SOFTWARE) &&
	    ktime_to_timespec_cond(skb->tstamp, tss.ts + 0))
		empty = 0;
	if (shhwtstamps &&
	    (sk->sk_tsflags & SOF_TIMESTAMPING_RAW_HARDWARE) &&
	    ktime_to_timespec_cond(shhwtstamps->hwtstamp, tss.t
```
```c
// [CVE-2017-7277 | Language: C | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
void __sock_recv_timestamp(struct msghdr *msg, struct sock *sk,
	struct sk_buff *skb)
{
	int need_software_tstamp = sock_flag(sk, SOCK_RCVTSTAMP);
	struct scm_timestamping tss;
	int empty = 1;
	struct skb_shared_hwtstamps *shhwtstamps =
		skb_hwtstamps(skb);
	if (need_software_tstamp && skb->tstamp == 0)
		__net_timestamp(skb);
	if (need_software_tstamp) {
		if (!sock_flag(sk, SOCK_RCVTSTAMPNS)) {
			struct timeval tv;
			skb_get_timestamp(skb, &tv);
			put_cmsg(msg, SOL_SOCKET, SCM_TIMESTAMP,
				 sizeof(tv), &tv);
		} else {
			struct timespe
```

---

### [CVE-2018-19842 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2018-19842 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
static x86newTokenType getToken(const char *str, size_t *begin, size_t *end) {
	while (begin && isspace ((ut8)str[*begin])) {
		++(*begin);
	}
	if (!str[*begin]) {
		*end = *begin;
		return TT_EOF;
	} else if (isalpha ((ut8)str[*begin])) {
		*end = *begin;
		while (end && isalnum ((ut8)str[*end])) {
			++(*end);
		}
		return TT_WORD;
	} else if (isdigit ((ut8)str[*begin])) {
		*end = *begin;
		while (end && isalnum ((ut8)str[*end])) {
			++(*end);
		}
		return TT_NUMBER;
	} else {
		*end = *begin + 1;
		return TT_SPECIAL;
	}
}
```
```c++
// [CVE-2018-19842 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
static x86newTokenType getToken(const char *str, size_t *begin, size_t *end) {
	if (*begin > strlen (str)) {
		return TT_EOF;
	}
	while (begin && str[*begin] && isspace ((ut8)str[*begin])) {
		++(*begin);
	}
	if (!str[*begin]) {
		*end = *begin;
		return TT_EOF;
	}
	if (isalpha ((ut8)str[*begin])) {
		*end = *begin;
		while (end && str[*end] && isalnum ((ut8)str[*end])) {
			++(*end);
		}
		return TT_WORD;
	}
	if (isdigit ((ut8)str[*begin])) {
		*end = *begin;
		while (end && isalnum ((ut8)str[*end])) {
			++(*end);
		}
		return TT_NUMBER;
	} e
```

---

### [CVE-2018-17292 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2018-17292 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
inline bool loadModule(const char* filename, IR::Module& outModule)
{
	std::vector<U8> fileBytes;
	if(!loadFile(filename, fileBytes)) { return false; }
	if(*(U32*)fileBytes.data() == 0x6d736100)
	{ return loadBinaryModule(fileBytes.data(), fileBytes.size(), outModule); }
	else
	{
		fileBytes.push_back(0);
		std::vector<WAST::Error> parseErrors;
		if(!WAST::parseModule(
			   (const char*)fileBytes.data(), fileBytes.size(), outModule, parseErrors))
		{
			Log::printf(Log::error, "Error parsing WebAssembly text file:\n");
			reportParseErrors(filename, parseErrors);
			return false;
		}
		return true;
	}
}
```
```c++
// [CVE-2018-17292 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
inline bool loadModule(const char* filename, IR::Module& outModule)
{
	std::vector<U8> fileBytes;
	if(!loadFile(filename, fileBytes)) { return false; }
	if(fileBytes.size() >= 4 && *(U32*)fileBytes.data() == 0x6d736100)
	{ return loadBinaryModule(fileBytes.data(), fileBytes.size(), outModule); }
	else
	{
		fileBytes.push_back(0);
		std::vector<WAST::Error> parseErrors;
		if(!WAST::parseModule(
			   (const char*)fileBytes.data(), fileBytes.size(), outModule, parseErrors))
		{
			Log::printf(Log::error, "Error parsing WebAssembly text file:\n");
```

---

### [CVE-2020-23915 | Language: C++ | CWE-125 (Out-of-bounds Read)]
```c++
// [CVE-2020-23915 | Language: C++ | CWE-125 (Out-of-bounds Read)] - VULNERABLE PATTERN
inline size_t codepoint_length(const char *s8, size_t l) {
  if (l) {
    auto b = static_cast<uint8_t>(s8[0]);
    if ((b & 0x80) == 0) {
      return 1;
    } else if ((b & 0xE0) == 0xC0) {
      return 2;
    } else if ((b & 0xF0) == 0xE0) {
      return 3;
    } else if ((b & 0xF8) == 0xF0) {
      return 4;
    }
  }
  return 0;
}
```
```c++
// [CVE-2020-23915 | Language: C++ | CWE-125 (Out-of-bounds Read)] - PATCHED SAFE PATTERN
inline size_t codepoint_length(const char *s8, size_t l) {
  if (l) {
    auto b = static_cast<uint8_t>(s8[0]);
    if ((b & 0x80) == 0) {
      return 1;
    } else if ((b & 0xE0) == 0xC0 && l >= 2) {
      return 2;
    } else if ((b & 0xF0) == 0xE0 && l >= 3) {
      return 3;
    } else if ((b & 0xF8) == 0xF0 && l >= 4) {
      return 4;
    }
  }
  return 0;
}
```

---

### [CVE-2020-15569 | Language: C++ | CWE-416 (Use After Free)]
```c++
// [CVE-2020-15569 | Language: C++ | CWE-416 (Use After Free)] - VULNERABLE PATTERN
PlayerGeneric::~PlayerGeneric()
{
	if (mixer)
		delete mixer;
	if (player)
	{
		if (mixer->isActive() && !mixer->isDeviceRemoved(player))
			mixer->removeDevice(player);
		delete player;
	}
	delete[] audioDriverName;
	delete listener;
}
```
```c++
// [CVE-2020-15569 | Language: C++ | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
PlayerGeneric::~PlayerGeneric()
{
	if (player)
	{
		if (mixer && mixer->isActive() && !mixer->isDeviceRemoved(player))
			mixer->removeDevice(player);
		delete player;
	}
	if (mixer)
		delete mixer;
	delete[] audioDriverName;
	delete listener;
}
```

---

### [CVE-2017-18202 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2017-18202 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
static bool __oom_reap_task_mm(struct task_struct *tsk, struct mm_struct *mm)
{
	struct mmu_gather tlb;
	struct vm_area_struct *vma;
	bool ret = true;
	mutex_lock(&oom_lock);
	if (!down_read_trylock(&mm->mmap_sem)) {
		ret = false;
		trace_skip_task_reaping(tsk->pid);
		goto unlock_oom;
	}
	if (mm_has_notifiers(mm)) {
		up_read(&mm->mmap_sem);
		schedule_timeout_idle(HZ);
		goto unlock_oom;
	}
	if (test_bit(MMF_OOM_SKIP, &mm->flags)) {
		up_read(&mm->mmap_sem);
		trace_skip_task_reaping(tsk->pid);
		goto unlock_oom;
	}
	trace_start_task_reaping(tsk->pid);
	set_bit(MMF_UNSTABLE, &mm->flags);
	tlb_gather_mmu(&tlb, mm, 0, -1);
	for (vma = mm->mmap ; vma; vma = vma->vm_next) {
		if (!can_madv_dontneed_vma(vma))
			continue;
		if (vma_is_anonymous(vma) || !(vma->vm_flags & VM_SHARED))
			unmap_page_range(&tlb, vma, vma->vm_start, vma->vm_end,
					 NULL);
	}
	tlb_finish_mmu(&tlb, 0, -1);
	pr_info("oom_reaper: reaped process %d (%s), now anon
```
```c
// [CVE-2017-18202 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
static bool __oom_reap_task_mm(struct task_struct *tsk, struct mm_struct *mm)
{
	struct mmu_gather tlb;
	struct vm_area_struct *vma;
	bool ret = true;
	mutex_lock(&oom_lock);
	if (!down_read_trylock(&mm->mmap_sem)) {
		ret = false;
		trace_skip_task_reaping(tsk->pid);
		goto unlock_oom;
	}
	if (mm_has_notifiers(mm)) {
		up_read(&mm->mmap_sem);
		schedule_timeout_idle(HZ);
		goto unlock_oom;
	}
	if (test_bit(MMF_OOM_SKIP, &mm->flags)) {
		up_read(&mm->mmap_sem);
		trace_skip_task_reaping(tsk->pid);
		goto unlock_oom;
	}
	trace_start_task_reaping
```

---

### [CVE-2017-16525 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2017-16525 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
void usb_serial_console_disconnect(struct usb_serial *serial)
{
	if (serial->port[0] == usbcons_info.port) {
		usb_serial_console_exit();
		usb_serial_put(serial);
	}
}
```
```c
// [CVE-2017-16525 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
void usb_serial_console_disconnect(struct usb_serial *serial)
{
	if (serial->port[0] && serial->port[0] == usbcons_info.port) {
		usb_serial_console_exit();
		usb_serial_put(serial);
	}
}
```

---

### [CVE-2016-7913 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2016-7913 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
static int xc2028_set_config(struct dvb_frontend *fe, void *priv_cfg)
{
	struct xc2028_data *priv = fe->tuner_priv;
	struct xc2028_ctrl *p    = priv_cfg;
	int                 rc   = 0;
	tuner_dbg("%s called\n", __func__);
	mutex_lock(&priv->lock);
	kfree(priv->ctrl.fname);
	memcpy(&priv->ctrl, p, sizeof(priv->ctrl));
	if (p->fname) {
		priv->ctrl.fname = kstrdup(p->fname, GFP_KERNEL);
		if (priv->ctrl.fname == NULL)
			rc = -ENOMEM;
	}
	if (!firmware_name[0] && p->fname &&
	    priv->fname && strcmp(p->fname, priv->fname))
		free_firmware(priv);
	if (priv->ctrl.max_len < 9)
		priv->ctrl.max_len = 13;
	if (priv->state == XC2028_NO_FIRMWARE) {
		if (!firmware_name[0])
			priv->fname = priv->ctrl.fname;
		else
			priv->fname = firmware_name;
		rc = request_firmware_nowait(THIS_MODULE, 1,
					     priv->fname,
					     priv->i2c_props.adap->dev.parent,
					     GFP_KERNEL,
					     fe, load_firmware_cb);
		if (rc < 0) {
			tuner_err("Fa
```
```c
// [CVE-2016-7913 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
static int xc2028_set_config(struct dvb_frontend *fe, void *priv_cfg)
{
	struct xc2028_data *priv = fe->tuner_priv;
	struct xc2028_ctrl *p    = priv_cfg;
	int                 rc   = 0;
	tuner_dbg("%s called\n", __func__);
	mutex_lock(&priv->lock);
	kfree(priv->ctrl.fname);
	priv->ctrl.fname = NULL;
	memcpy(&priv->ctrl, p, sizeof(priv->ctrl));
	if (p->fname) {
		priv->ctrl.fname = kstrdup(p->fname, GFP_KERNEL);
		if (priv->ctrl.fname == NULL)
			return -ENOMEM;
	}
	if (!firmware_name[0] && p->fname &&
	    priv->fname && strcmp(p->fname, priv->f
```

---

### [CVE-2017-15129 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2017-15129 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
struct net *get_net_ns_by_id(struct net *net, int id)
{
	struct net *peer;
	if (id < 0)
		return NULL;
	rcu_read_lock();
	spin_lock_bh(&net->nsid_lock);
	peer = idr_find(&net->netns_ids, id);
	if (peer)
		get_net(peer);
	spin_unlock_bh(&net->nsid_lock);
	rcu_read_unlock();
	return peer;
}
```
```c
// [CVE-2017-15129 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
struct net *get_net_ns_by_id(struct net *net, int id)
{
	struct net *peer;
	if (id < 0)
		return NULL;
	rcu_read_lock();
	spin_lock_bh(&net->nsid_lock);
	peer = idr_find(&net->netns_ids, id);
	if (peer)
		peer = maybe_get_net(peer);
	spin_unlock_bh(&net->nsid_lock);
	rcu_read_unlock();
	return peer;
}
```

---

### [CVE-2015-8962 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2015-8962 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
sg_common_write(Sg_fd * sfp, Sg_request * srp,
		unsigned char *cmnd, int timeout, int blocking)
{
	int k, at_head;
	Sg_device *sdp = sfp->parentdp;
	sg_io_hdr_t *hp = &srp->header;
	srp->data.cmd_opcode = cmnd[0];
	hp->status = 0;
	hp->masked_status = 0;
	hp->msg_status = 0;
	hp->info = 0;
	hp->host_status = 0;
	hp->driver_status = 0;
	hp->resid = 0;
	SCSI_LOG_TIMEOUT(4, sg_printk(KERN_INFO, sfp->parentdp,
			"sg_common_write:  scsi opcode=0x%02x, cmd_size=%d\n",
			(int) cmnd[0], (int) hp->cmd_len));
	k = sg_start_req(srp, cmnd);
	if (k) {
		SCSI_LOG_TIMEOUT(1, sg_printk(KERN_INFO, sfp->parentdp,
			"sg_common_write: start_req err=%d\n", k));
		sg_finish_rem_req(srp);
		return k;
	}
	if (atomic_read(&sdp->detaching)) {
		if (srp->bio)
			blk_end_request_all(srp->rq, -EIO);
		sg_finish_rem_req(srp);
		return -ENODEV;
	}
	hp->duration = jiffies_to_msecs(jiffies);
	if (hp->interface_id != '\0' &&
	    (SG_FLAG_Q_AT_TAIL & hp->flags))
		a
```
```c
// [CVE-2015-8962 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
sg_common_write(Sg_fd * sfp, Sg_request * srp,
		unsigned char *cmnd, int timeout, int blocking)
{
	int k, at_head;
	Sg_device *sdp = sfp->parentdp;
	sg_io_hdr_t *hp = &srp->header;
	srp->data.cmd_opcode = cmnd[0];
	hp->status = 0;
	hp->masked_status = 0;
	hp->msg_status = 0;
	hp->info = 0;
	hp->host_status = 0;
	hp->driver_status = 0;
	hp->resid = 0;
	SCSI_LOG_TIMEOUT(4, sg_printk(KERN_INFO, sfp->parentdp,
			"sg_common_write:  scsi opcode=0x%02x, cmd_size=%d\n",
			(int) cmnd[0], (int) hp->cmd_len));
	k = sg_start_req(srp, cmnd);
	if (k) {
		
```

---

### [CVE-2015-8961 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2015-8961 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
int __ext4_journal_stop(const char *where, unsigned int line, handle_t *handle)
{
	struct super_block *sb;
	int err;
	int rc;
	if (!ext4_handle_valid(handle)) {
		ext4_put_nojournal(handle);
		return 0;
	}
	if (!handle->h_transaction) {
		err = jbd2_journal_stop(handle);
		return handle->h_err ? handle->h_err : err;
	}
	sb = handle->h_transaction->t_journal->j_private;
	err = handle->h_err;
	rc = jbd2_journal_stop(handle);
	if (!err)
		err = rc;
	if (err)
		__ext4_std_error(sb, where, line, err);
	return err;
}
```
```c
// [CVE-2015-8961 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
int __ext4_journal_stop(const char *where, unsigned int line, handle_t *handle)
{
	struct super_block *sb;
	int err;
	int rc;
	if (!ext4_handle_valid(handle)) {
		ext4_put_nojournal(handle);
		return 0;
	}
	err = handle->h_err;
	if (!handle->h_transaction) {
		rc = jbd2_journal_stop(handle);
		return err ? err : rc;
	}
	sb = handle->h_transaction->t_journal->j_private;
	rc = jbd2_journal_stop(handle);
	if (!err)
		err = rc;
	if (err)
		__ext4_std_error(sb, where, line, err);
	return err;
}
```

---

### [CVE-2016-7912 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2016-7912 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
static void ffs_user_copy_worker(struct work_struct *work)
{
	struct ffs_io_data *io_data = container_of(work, struct ffs_io_data,
						   work);
	int ret = io_data->req->status ? io_data->req->status :
					 io_data->req->actual;
	if (io_data->read && ret > 0) {
		use_mm(io_data->mm);
		ret = copy_to_iter(io_data->buf, ret, &io_data->data);
		if (iov_iter_count(&io_data->data))
			ret = -EFAULT;
		unuse_mm(io_data->mm);
	}
	io_data->kiocb->ki_complete(io_data->kiocb, ret, ret);
	if (io_data->ffs->ffs_eventfd &&
	    !(io_data->kiocb->ki_flags & IOCB_EVENTFD))
		eventfd_signal(io_data->ffs->ffs_eventfd, 1);
	usb_ep_free_request(io_data->ep, io_data->req);
	io_data->kiocb->private = NULL;
	if (io_data->read)
		kfree(io_data->to_free);
	kfree(io_data->buf);
	kfree(io_data);
}
```
```c
// [CVE-2016-7912 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
static void ffs_user_copy_worker(struct work_struct *work)
{
	struct ffs_io_data *io_data = container_of(work, struct ffs_io_data,
						   work);
	int ret = io_data->req->status ? io_data->req->status :
					 io_data->req->actual;
	bool kiocb_has_eventfd = io_data->kiocb->ki_flags & IOCB_EVENTFD;
	if (io_data->read && ret > 0) {
		use_mm(io_data->mm);
		ret = copy_to_iter(io_data->buf, ret, &io_data->data);
		if (iov_iter_count(&io_data->data))
			ret = -EFAULT;
		unuse_mm(io_data->mm);
	}
	io_data->kiocb->ki_complete(io_data->kiocb, ret, ret)
```

---

### [CVE-2016-4805 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2016-4805 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
int ppp_register_net_channel(struct net *net, struct ppp_channel *chan)
{
	struct channel *pch;
	struct ppp_net *pn;
	pch = kzalloc(sizeof(struct channel), GFP_KERNEL);
	if (!pch)
		return -ENOMEM;
	pn = ppp_pernet(net);
	pch->ppp = NULL;
	pch->chan = chan;
	pch->chan_net = net;
	chan->ppp = pch;
	init_ppp_file(&pch->file, CHANNEL);
	pch->file.hdrlen = chan->hdrlen;
#ifdef CONFIG_PPP_MULTILINK
	pch->lastseq = -1;
#endif
	init_rwsem(&pch->chan_sem);
	spin_lock_init(&pch->downl);
	rwlock_init(&pch->upl);
	spin_lock_bh(&pn->all_channels_lock);
	pch->file.index = ++pn->last_channel_index;
	list_add(&pch->list, &pn->new_channels);
	atomic_inc(&channel_count);
	spin_unlock_bh(&pn->all_channels_lock);
	return 0;
}
```
```c
// [CVE-2016-4805 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
int ppp_register_net_channel(struct net *net, struct ppp_channel *chan)
{
	struct channel *pch;
	struct ppp_net *pn;
	pch = kzalloc(sizeof(struct channel), GFP_KERNEL);
	if (!pch)
		return -ENOMEM;
	pn = ppp_pernet(net);
	pch->ppp = NULL;
	pch->chan = chan;
	pch->chan_net = get_net(net);
	chan->ppp = pch;
	init_ppp_file(&pch->file, CHANNEL);
	pch->file.hdrlen = chan->hdrlen;
#ifdef CONFIG_PPP_MULTILINK
	pch->lastseq = -1;
#endif
	init_rwsem(&pch->chan_sem);
	spin_lock_init(&pch->downl);
	rwlock_init(&pch->upl);
	spin_lock_bh(&pn->all_channels_l
```

---

### [CVE-2019-20918 | Language: C++ | CWE-416 (Use After Free)]
```c++
// [CVE-2019-20918 | Language: C++ | CWE-416 (Use After Free)] - VULNERABLE PATTERN
SilenceMessage(const std::string& mask, const std::string& flags)
		: ClientProtocol::Message("SILENCE")
	{
		PushParam(mask);
		PushParamRef(flags);
	}
```
```c++
// [CVE-2019-20918 | Language: C++ | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
SilenceMessage(const std::string& mask, const std::string& flags)
		: ClientProtocol::Message("SILENCE")
	{
		PushParam(mask);
		PushParam(flags);
	}
```

---

### [CVE-2017-17053 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2017-17053 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
static inline int init_new_context(struct task_struct *tsk,
				   struct mm_struct *mm)
{
	#ifdef CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS
	if (cpu_feature_enabled(X86_FEATURE_OSPKE)) {
		mm->context.pkey_allocation_map = 0x1;
		mm->context.execute_only_pkey = -1;
	}
	#endif
	init_new_context_ldt(tsk, mm);
	return 0;
}
```
```c
// [CVE-2017-17053 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
static inline int init_new_context(struct task_struct *tsk,
				   struct mm_struct *mm)
{
	#ifdef CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS
	if (cpu_feature_enabled(X86_FEATURE_OSPKE)) {
		mm->context.pkey_allocation_map = 0x1;
		mm->context.execute_only_pkey = -1;
	}
	#endif
	return init_new_context_ldt(tsk, mm);
}
```

---

### [MITRE-0084 | Language: C | CWE-416 (Use After Free)]
```c
// [MITRE-0084 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
char* ptr = (char*)malloc (SIZE);if (err) {abrt = 1;free(ptr);}...if (abrt) {logError("operation aborted before commit", ptr);}
```

---

### [CVE-2016-10150 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2016-10150 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
static int kvm_ioctl_create_device(struct kvm *kvm,
				   struct kvm_create_device *cd)
{
	struct kvm_device_ops *ops = NULL;
	struct kvm_device *dev;
	bool test = cd->flags & KVM_CREATE_DEVICE_TEST;
	int ret;
	if (cd->type >= ARRAY_SIZE(kvm_device_ops_table))
		return -ENODEV;
	ops = kvm_device_ops_table[cd->type];
	if (ops == NULL)
		return -ENODEV;
	if (test)
		return 0;
	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;
	dev->ops = ops;
	dev->kvm = kvm;
	mutex_lock(&kvm->lock);
	ret = ops->create(dev, cd->type);
	if (ret < 0) {
		mutex_unlock(&kvm->lock);
		kfree(dev);
		return ret;
	}
	list_add(&dev->vm_node, &kvm->devices);
	mutex_unlock(&kvm->lock);
	if (ops->init)
		ops->init(dev);
	ret = anon_inode_getfd(ops->name, &kvm_device_fops, dev, O_RDWR | O_CLOEXEC);
	if (ret < 0) {
		ops->destroy(dev);
		mutex_lock(&kvm->lock);
		list_del(&dev->vm_node);
		mutex_unlock(&kvm->lock);
		return ret;
	}
	kvm_get_kvm(kvm
```
```c
// [CVE-2016-10150 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
static int kvm_ioctl_create_device(struct kvm *kvm,
				   struct kvm_create_device *cd)
{
	struct kvm_device_ops *ops = NULL;
	struct kvm_device *dev;
	bool test = cd->flags & KVM_CREATE_DEVICE_TEST;
	int ret;
	if (cd->type >= ARRAY_SIZE(kvm_device_ops_table))
		return -ENODEV;
	ops = kvm_device_ops_table[cd->type];
	if (ops == NULL)
		return -ENODEV;
	if (test)
		return 0;
	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;
	dev->ops = ops;
	dev->kvm = kvm;
	mutex_lock(&kvm->lock);
	ret = ops->create(dev, cd->type);
	if (re
```

---

### [CVE-2018-20961 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2018-20961 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
static int f_midi_set_alt(struct usb_function *f, unsigned intf, unsigned alt)
{
	struct f_midi *midi = func_to_midi(f);
	unsigned i;
	int err;
	if (intf != midi->ms_id)
		return 0;
	err = f_midi_start_ep(midi, f, midi->in_ep);
	if (err)
		return err;
	err = f_midi_start_ep(midi, f, midi->out_ep);
	if (err)
		return err;
	while (kfifo_avail(&midi->in_req_fifo)) {
		struct usb_request *req =
			midi_alloc_ep_req(midi->in_ep, midi->buflen);
		if (req == NULL)
			return -ENOMEM;
		req->length = 0;
		req->complete = f_midi_complete;
		kfifo_put(&midi->in_req_fifo, req);
	}
	for (i = 0; i < midi->qlen && err == 0; i++) {
		struct usb_request *req =
			midi_alloc_ep_req(midi->out_ep, midi->buflen);
		if (req == NULL)
			return -ENOMEM;
		req->complete = f_midi_complete;
		err = usb_ep_queue(midi->out_ep, req, GFP_ATOMIC);
		if (err) {
			ERROR(midi, "%s: couldn't enqueue request: %d\n",
				    midi->out_ep->name, err);
			free_ep_req(midi->o
```
```c
// [CVE-2018-20961 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
static int f_midi_set_alt(struct usb_function *f, unsigned intf, unsigned alt)
{
	struct f_midi *midi = func_to_midi(f);
	unsigned i;
	int err;
	if (intf != midi->ms_id)
		return 0;
	err = f_midi_start_ep(midi, f, midi->in_ep);
	if (err)
		return err;
	err = f_midi_start_ep(midi, f, midi->out_ep);
	if (err)
		return err;
	while (kfifo_avail(&midi->in_req_fifo)) {
		struct usb_request *req =
			midi_alloc_ep_req(midi->in_ep, midi->buflen);
		if (req == NULL)
			return -ENOMEM;
		req->length = 0;
		req->complete = f_midi_complete;
		kfifo_put(&mi
```

---

### [CVE-2017-16527 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2017-16527 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
void snd_usb_mixer_disconnect(struct usb_mixer_interface *mixer)
{
	usb_kill_urb(mixer->urb);
	usb_kill_urb(mixer->rc_urb);
}
```
```c
// [CVE-2017-16527 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
void snd_usb_mixer_disconnect(struct usb_mixer_interface *mixer)
{
	if (mixer->disconnected)
		return;
	if (mixer->urb)
		usb_kill_urb(mixer->urb);
	if (mixer->rc_urb)
		usb_kill_urb(mixer->rc_urb);
	mixer->disconnected = true;
}
```

---

### [CVE-2018-7480 | Language: C | CWE-416 (Use After Free)]
```c
// [CVE-2018-7480 | Language: C | CWE-416 (Use After Free)] - VULNERABLE PATTERN
int blkcg_init_queue(struct request_queue *q)
{
	struct blkcg_gq *new_blkg, *blkg;
	bool preloaded;
	int ret;
	new_blkg = blkg_alloc(&blkcg_root, q, GFP_KERNEL);
	if (!new_blkg)
		return -ENOMEM;
	preloaded = !radix_tree_preload(GFP_KERNEL);
	rcu_read_lock();
	spin_lock_irq(q->queue_lock);
	blkg = blkg_create(&blkcg_root, q, new_blkg);
	spin_unlock_irq(q->queue_lock);
	rcu_read_unlock();
	if (preloaded)
		radix_tree_preload_end();
	if (IS_ERR(blkg)) {
		blkg_free(new_blkg);
		return PTR_ERR(blkg);
	}
	q->root_blkg = blkg;
	q->root_rl.blkg = blkg;
	ret = blk_throtl_init(q);
	if (ret) {
		spin_lock_irq(q->queue_lock);
		blkg_destroy_all(q);
		spin_unlock_irq(q->queue_lock);
	}
	return ret;
}
```
```c
// [CVE-2018-7480 | Language: C | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
int blkcg_init_queue(struct request_queue *q)
{
	struct blkcg_gq *new_blkg, *blkg;
	bool preloaded;
	int ret;
	new_blkg = blkg_alloc(&blkcg_root, q, GFP_KERNEL);
	if (!new_blkg)
		return -ENOMEM;
	preloaded = !radix_tree_preload(GFP_KERNEL);
	rcu_read_lock();
	spin_lock_irq(q->queue_lock);
	blkg = blkg_create(&blkcg_root, q, new_blkg);
	spin_unlock_irq(q->queue_lock);
	rcu_read_unlock();
	if (preloaded)
		radix_tree_preload_end();
	if (IS_ERR(blkg))
		return PTR_ERR(blkg);
	q->root_blkg = blkg;
	q->root_rl.blkg = blkg;
	ret = blk_throtl_init(q)
```

---

### [DPO-2512 | Language: C++ | CWE-416 (Use After Free)]
```c++
// [DPO-2512 | Language: C++ | CWE-416 (Use After Free)] - VULNERABLE PATTERN
#include <iostream>
class Resource {
public:
    Resource() { std::cout << "Resource acquired\n"; }
    ~Resource() { std::cout << "Resource destroyed\n"; }
};
Resource* getResource() {
    return new Resource();
}
void useResource(Resource* r) {
    if (r != nullptr) {
        std::cout << "Using resource\n";
    } else {
        std::cout << "No resource to use\n";
    }
}
int main() {
    Resource* r = getResource();
    useResource(r);
    delete r;
    useResource(r);
    return 0;
}
```
```c++
// [DPO-2512 | Language: C++ | CWE-416 (Use After Free)] - PATCHED SAFE PATTERN
#include <iostream>
#include <memory>
class Resource {
public:
    Resource() { std::cout << "Resource acquired\n"; }
    ~Resource() { std::cout << "Resource destroyed\n"; }
};
std::unique_ptr<Resource> getResource() {
    return std::make_unique<Resource>();
}
void useResource(const std::unique_ptr<Resource>& r) {
    if (r != nullptr) {
        std::cout << "Using resource\n";
    } else {
        std::cout << "No resource to use\n";
    }
}
int main() {
    std::unique_ptr<Resource> r = getResource();
    useResource(r);
    r.reset();
    
```

---

### [MITRE-0087 | Language: Go | CWE-476 (NULL Pointer Dereference)]
```go
// [MITRE-0087 | Language: Go | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
func HandleRequest(client http.Client, request *http.Request) (*http.Response, error) {
                        response, err := client.Do(request)
                        defer response.Body.Close()
                        if err != nil {
                              return nil, err
                        }...
                     }
```

---

### [MITRE-0086 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [MITRE-0086 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
...
                     IntentFilter filter = new IntentFilter("com.example.URLHandler.openURL");MyReceiver receiver = new MyReceiver();registerReceiver(receiver, filter);
                     ...
                     public class UrlHandlerReceiver extends BroadcastReceiver {
                        @Overridepublic void onReceive(Context context, Intent intent) {
                              if("com.example.URLHandler.openURL".equals(intent.getAction())) {String URL = intent.getStringExtra("URLToOpen");int length = URL.length();
                                 ...
                                 }
                           }
                     }
```

---

### [DPO-2481 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [DPO-2481 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
import java.util.HashMap;
import java.util.Map;
public class Example {
    private Map<String, Object> map = new HashMap<>();
    public void addToMap(String key, Object value) {
        map.put(key, value);
    }
    public Object getFromMap(String key) {
        return map.get(key);
    }
    public static void main(String[] args) {
        Example example = new Example();
        example.addToMap("key", null);
        Object value = example.getFromMap("key");
        value.toString();
    }
}
```
```java
// [DPO-2481 | Language: Java | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
public class Example {
    private Map<String, Object> map = new HashMap<>();
    public void addToMap(String key, Object value) {
        map.put(key, value);
    }
    public Optional<Object> getFromMap(String key) {
        return Optional.ofNullable(map.get(key));
    }
    public static void main(String[] args) {
        Example example = new Example();
        example.addToMap("key", null);
        Optional<Object> value = example.getFromMap("key");
        if (val
```

---

### [DPO-2582 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-2582 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class Program
{
    public static void Main(string[] args)
    {
        string input = Console.ReadLine();
        ProcessInput(input);
    }
    public static void ProcessInput(string input)
    {
        if (input.Length > 0)
        {
            Console.WriteLine("Processing input...");
            Console.WriteLine(input.ToUpper());
        }
    }
}
```
```c#
// [DPO-2582 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
using System;
public class Program
{
    public static void Main(string[] args)
    {
        string input = Console.ReadLine();
        ProcessInput(input);
    }
    public static void ProcessInput(string input)
    {
        if (!string.IsNullOrEmpty(input))
        {
            Console.WriteLine("Processing input..."); inclusion of String.IsNullOrEmpty() method to check for null or empty strings
            Console.WriteLine(input.ToUpper());
        }
    }
}
```

---

### [DPO-2503 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [DPO-2503 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class Main {
    public static void main(String[] args) {
        Object obj = null;
        obj.toString();
    }
}
```
```java
// [DPO-2503 | Language: Java | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
public class Main {
    public static void main(String[] args) {
        Object obj = null;
        if (obj != null) {
            System.out.println(obj.toString());
        } else {
            System.out.println("Object is null");
        }
    }
}
```

---

### [DPO-1874 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-1874 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class Program
{
    public static void Main()
    {
        string myString = null;
        Console.WriteLine(myString.Length);
    }
}
```
```c#
// [DPO-1874 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        string myString = String.Empty;
        Console.WriteLine(myString.Length);
    }
}
```

---

### [DPO-1212 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [DPO-1212 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
class User {
    String name;
    User(String name) {
        this.name = name;
    }
    @Override
    public boolean equals(Object obj) {
        if (obj == null || !(obj instanceof User)) {
            return false;
        }
        User otherUser = (User) obj;
        return this.name.equals(otherUser.name);
    }
}
public class Main {
    public static void main(String[] args) {
        User user1 = new User("Alice");
        User user2 = null;
        System.out.println(user1.equals(user2));
    }
}
```
```java
// [DPO-1212 | Language: Java | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
class User {
    String name;
    User(String name) {
        this.name = name;
    }
    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (obj == null || getClass() != obj.getClass()) {
            return false;
        }
        User otherUser = (User) obj;
        return name != null && name.equals(otherUser.name);
    }
}
public class Main {
    public static void main(String[] args) {
        User user1 = new User("Alice");
        User user2 = null;
        System.o
```

---

### [DPO-0774 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-0774 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        User user = getUser();
        Console.WriteLine(user.Name);
    }
    public static User getUser()
    {
        return null;
    }
}
public class User
{
    public string Name { get; set; }
}
```
```c#
// [DPO-0774 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        User user = getUser();
        if (user != null)
        {
            Console.WriteLine(user.Name);
        }
        else
        {
            Console.WriteLine("No user found");
        }
    }
    public static User getUser()
    {
        return null;
    }
}
public class User
{
    public string Name { get; set; }
}
```

---

### [DPO-3279 | Language: Go | CWE-476 (NULL Pointer Dereference)]
```go
// [DPO-3279 | Language: Go | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
package main
import "fmt"
func main() {
    var s *string
    fmt.Println(*s)
}
```
```go
// [DPO-3279 | Language: Go | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
package main
import "fmt"
func main() {
    var s string
    fmt.Println(s)
}
```

---

### [DPO-0012 | Language: Python | CWE-476 (NULL Pointer Dereference)]
```python
// [DPO-0012 | Language: Python | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
import flask
app = flask.Flask(__name__)
@app.route('/evaluate', methods=['POST'])
def evaluate():
    data = flask.request.json
    result = eval(data['expression'])
    return str(result)
if __name__ == "__main__":
    app.run()
```
```python
// [DPO-0012 | Language: Python | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
from flask import Flask, request, jsonify
import ast
app = Flask(__name__)
class MathNodeVisitor(ast.NodeVisitor):
    def visit_Num(self, node):
        raise ValueError("Unsupported operation")
    def visit_Str(self, node):
        raise ValueError("Unsupported operation")
    def visit_NameConstant(self, node):
        raise ValueError("Unsupported operation")
    def visit_Lambda(self, node):
        raise ValueError("Unsupported operation")
    def visit_Ellipsis(self, node):
        raise ValueError("Unsupported operation")
    def gener
```

---

### [DPO-1988 | Language: Go | CWE-476 (NULL Pointer Dereference)]
```go
// [DPO-1988 | Language: Go | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
package main
import "fmt"
func main() {
    defer func() {
        if r := recover(); r != nil {
            fmt.Println("Recovered from panic")
        }
    }()
    var a *int
    *a = 5
}
```
```go
// [DPO-1988 | Language: Go | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
package main
import "fmt"
func main() {
    defer func() {
        if r := recover(); r != nil {
            fmt.Println("Recovered from panic")
        }
    }()
    var a *int = new(int)
    *a = 5
}
```

---

### [DPO-4429 | Language: JavaScript | CWE-476 (NULL Pointer Dereference)]
```javascript
// [DPO-4429 | Language: JavaScript | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
let obj = null;
try {
    console.log(obj.property);
} catch (error) {
    console.error('An error occurred:', error);
}
```
```javascript
// [DPO-4429 | Language: JavaScript | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
let obj = null;
if (obj !== null && obj !== undefined) {
    try {
        console.log(obj.property);
    } catch (error) {
        console.error('An error occurred:', error); readyState
    }
} else {
    console.error('Cannot access property of null or undefined object');
}
```

---

### [DPO-0184 | Language: Go | CWE-476 (NULL Pointer Dereference)]
```go
// [DPO-0184 | Language: Go | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
package main
import "fmt"
type User struct {
    Name string
}
func getUser(id int) (*User, error) {
    if id <= 0 {
        return nil, fmt.Errorf("Invalid ID")
    }
    return &User{Name: "John Doe"}, nil
}
func main() {
    user, err := getUser(-1)
    if err != nil {
        fmt.Println(err)
        return
    }
    fmt.Println(user.Name)
}
```
```go
// [DPO-0184 | Language: Go | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
package main
import (
	"errors"
	"fmt"
)
type User struct {
	Name string
}
func getUser(id int) (*User, error) {
	if id <= 0 {
		return nil, errors.New("Invalid ID")
	}
	return &User{Name: "John Doe"}, nil
}
func main() {
	user, err := getUser(-1)
	if err != nil {
		fmt.Println(err)
		return
	}
	if user == nil {
		fmt.Println("User is nil")
		return
	}
	fmt.Println(user.Name)
}
```

---

### [DPO-0585 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [DPO-0585 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
import java.util.ArrayList;
import java.util.List;
public class Main {
    public static void main(String[] args) {
        List<String> list = new ArrayList<>();
        list.add("element1");
        list.add(null);
        list.add("element3");
        printElements(list);
    }
    public static void printElements(List<String> list) {
        for (String element : list) {
            System.out.println(element.toUpperCase());
        }
    }
}
```
```java
// [DPO-0585 | Language: Java | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
import java.util.ArrayList;
import java.util.List;
public class Main {
    public static void main(String[] args) {
        List<String> list = new ArrayList<>();
        list.add("element1");
        list.add(null);
        list.add("element3");
        printElements(list);
    }
    public static void printElements(List<String> list) {
        for (String element : list) {
            if (element != null) {
                System.out.println(element.toUpperCase());
            } else {
                System.out.println("NULL");
            }
```

---

### [DPO-3185 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [DPO-3185 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
import java.util.HashMap;
import java.util.Map;
public class Main {
    private Map<String, String> myMap = new HashMap<>();
    public void addToMap(String key, String value) {
        myMap.put(key, value);
    }
    public String getFromMap(String key) {
        return myMap.get(key);
    }
    public static void main(String[] args) {
        Main main = new Main();
        main.addToMap("key", "value");
        System.out.println(main.getFromMap("key"));
        System.out.println(main.getFromMap("nonExistentKey"));
    }
}
```
```java
// [DPO-3185 | Language: Java | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
import java.util.HashMap;
import java.util.Map;
public class Main {
    private Map<String, String> myMap = new HashMap<>();
    public void addToMap(String key, String value) {
        if (key != null && value != null) {
            myMap.put(key, value);
        } else {
            throw new IllegalArgumentException("Null keys or values are not allowed.");
        }
    }
    public String getFromMap(String key) {
        if (myMap.containsKey(key)) {
            return myMap.get(key);
        } else {
            throw new IllegalArgumentEx
```

---

### [DPO-0129 | Language: Go | CWE-476 (NULL Pointer Dereference)]
```go
// [DPO-0129 | Language: Go | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
package main
import "fmt"
type User struct {
    Name string
}
func main() {
    var u *User
    fmt.Println(u.Name)
}
```
```go
// [DPO-0129 | Language: Go | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
package main
import "fmt"
type User struct {
    Name string
}
func main() {
    var u *User
    if u == nil {
        fmt.Println("User pointer is nil")
    } else {
        fmt.Println(u.Name)
    }
}
```

---

### [DPO-3251 | Language: Java | CWE-476 (NULL Pointer Dereference)]
```java
// [DPO-3251 | Language: Java | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class Example {
    private ExampleObject obj;
    public void modifyState() {
        if(obj != null) {
            obj.modify();
        }
    }
}
class ExampleObject {
    private int value;
    public void modify() {
        this.value = 10;
    }
}
```
```java
// [DPO-3251 | Language: Java | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
public class Example {
    private ExampleObject obj;
    public void modifyState() {
        if(obj != null) {
            obj.modify();
        } else {
            System.out.println("Object is null. Cannot modify state.");
        }
    }
}
class ExampleObject {
    private int value;
    public void modify() {Bs
        this.value = 10;
    }
}
```

---

### [DPO-3352 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-3352 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class Program
{
    public static void Main()
    {
        var obj = new MyClass();
        obj.MyMethod();
    }
}
public class MyClass
{
    private string myString;
    public void MyMethod()
    {
        Console.WriteLine(myString.Length);
    }
}
```
```c#
// [DPO-3352 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
public class Program
{
    public static void Main()
    {
        var obj = new MyClass("Hello World");
        obj.MyMethod();
    }
}
public class MyClass
{
    private string myString;
    public MyClass(string str)
    {
        myString = str;
    }
    public void MyMethod()
    {
        if(myString != null)
            Console.WriteLine(myString.Length);
        else
            Console.WriteLine("The string is null.");
    }
}
```

---

### [DPO-2472 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-2472 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class ExampleClass
{
    public string ExampleProperty { get; set; }
    public void ExampleMethod()
    {
        Console.WriteLine(ExampleProperty);
    }
}
public class Program
{
    static void Main(string[] args)
    {
        ExampleClass exampleObject = null;
        exampleObject.ExampleMethod();
    }
}
```
```c#
// [DPO-2472 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
public class ExampleClass
{
    public string ExampleProperty { get; set; }
    public void ExampleMethod()
    {
        if(ExampleProperty != null)
            Console.WriteLine(ExampleProperty);
        else
            Console.WriteLine("ExampleProperty is null");
    }
}
public class Program
{
    static void Main(string[] args)
    {
        ExampleClass exampleObject = new ExampleClass();
        if(exampleObject != null)
            exampleObject.ExampleMethod();
        else
            Console.WriteLine("exampleObject is null");
    }
```

---

### [DPO-2608 | Language: Go | CWE-476 (NULL Pointer Dereference)]
```go
// [DPO-2608 | Language: Go | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
package main
import "fmt"
type Person struct {
    Name string
}
func (p *Person) SayHello() {
    fmt.Println("Hello, my name is", p.Name)
}
func main() {
    var p *Person = nil
    p.SayHello()
}
```
```go
// [DPO-2608 | Language: Go | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
package main
import "fmt"
type Person struct {
	Name string
}
func (p *Person) SayHello() {
	if p == nil {
		fmt.Println("The person is nil")
		return
	}
	fmt.Println("Hello, my name is", p.Name)
}
func main() {
	var p *Person = nil
	p.SayHello()
}
```

---

### [DPO-2703 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-2703 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class Program
{
    public static void Main()
    {
        Object myObject;
        myObject.ToString();
    }
}
```
```c#
// [DPO-2703 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
public class Program
{
    public static void Main()
    {
        Object myObject = new Object();
        myObject.ToString();
    }
}
```

---

### [DPO-0015 | Language: C# | CWE-476 (NULL Pointer Dereference)]
```c#
// [DPO-0015 | Language: C# | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
public class app_handler
{
    public static void Main(string[] args)
    {
        Console.WriteLine("Enter your name:");
        string userInput = Console.ReadLine();
        char[] userInputArray = userInput.ToCharArray();
        char[] secretArray = new char[10];
        for (int i = 0; i <= userInputArray.Length; i++)
        {
            secretArray[i] = userInputArray[i];
        }
        string secretMessage = new string(secretArray);
        Console.WriteLine("Your secret message is: " + secretMessage);
    }
}
```
```c#
// [DPO-0015 | Language: C# | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
using System;
public class SecureClass
{
    public static void Main(string[] args)
    {
        Console.WriteLine("Enter your name:");
        string userInput = Console.ReadLine();
        if (userInput.Length > 10)
        {
            userInput = userInput.Substring(0, 10);
        }
        char[] userInputArray = userInput.ToCharArray();
        char[] secretArray = new char[10];
        for (int i = 0; i < userInputArray.Length; i++)
        {
            secretArray[i] = userInputArray[i]; inclusion of condition to prevent buffer over
```

---

### [CVE-2020-13775 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [CVE-2020-13775 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
void CClient::EchoMessage(const CMessage& Message) {
    CMessage EchoedMessage = Message;
    for (CClient* pClient : GetClients()) {
        if (pClient->HasEchoMessage() ||
            (pClient != this && (m_pNetwork->IsChan(Message.GetParam(0)) ||
                                 pClient->HasSelfMessage()))) {
            EchoedMessage.SetNick(GetNickMask());
            pClient->PutClient(EchoedMessage);
        }
    }
}
```
```c++
// [CVE-2020-13775 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
void CClient::EchoMessage(const CMessage& Message) {
    CMessage EchoedMessage = Message;
    for (CClient* pClient : GetClients()) {
        if (pClient->HasEchoMessage() ||
            (pClient != this && ((m_pNetwork && m_pNetwork->IsChan(Message.GetParam(0))) ||
                                 pClient->HasSelfMessage()))) {
            EchoedMessage.SetNick(GetNickMask());
            pClient->PutClient(EchoedMessage);
        }
    }
}
```

---

### [CVE-2012-1097 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2012-1097 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
static int fill_thread_core_info(struct elf_thread_core_info *t,
				 const struct user_regset_view *view,
				 long signr, size_t *total)
{
	unsigned int i;
	fill_prstatus(&t->prstatus, t->task, signr);
	(void) view->regsets[0].get(t->task, &view->regsets[0],
				    0, sizeof(t->prstatus.pr_reg),
				    &t->prstatus.pr_reg, NULL);
	fill_note(&t->notes[0], "CORE", NT_PRSTATUS,
		  sizeof(t->prstatus), &t->prstatus);
	*total += notesize(&t->notes[0]);
	do_thread_regset_writeback(t->task, &view->regsets[0]);
	for (i = 1; i < view->n; ++i) {
		const struct user_regset *regset = &view->regsets[i];
		do_thread_regset_writeback(t->task, regset);
		if (regset->core_note_type &&
		    (!regset->active || regset->active(t->task, regset))) {
			int ret;
			size_t size = regset->n * regset->size;
			void *data = kmalloc(size, GFP_KERNEL);
			if (unlikely(!data))
				return 0;
			ret = regset->get(t->task, regset,
					  0, size, data, NULL);
			
```
```c
// [CVE-2012-1097 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
static int fill_thread_core_info(struct elf_thread_core_info *t,
				 const struct user_regset_view *view,
				 long signr, size_t *total)
{
	unsigned int i;
	fill_prstatus(&t->prstatus, t->task, signr);
	(void) view->regsets[0].get(t->task, &view->regsets[0],
				    0, sizeof(t->prstatus.pr_reg),
				    &t->prstatus.pr_reg, NULL);
	fill_note(&t->notes[0], "CORE", NT_PRSTATUS,
		  sizeof(t->prstatus), &t->prstatus);
	*total += notesize(&t->notes[0]);
	do_thread_regset_writeback(t->task, &view->regsets[0]);
	for (i = 1; i < view->n; ++i) {
		c
```

---

### [CVE-2012-1146 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2012-1146 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
static void mem_cgroup_usage_unregister_event(struct cgroup *cgrp,
	struct cftype *cft, struct eventfd_ctx *eventfd)
{
	struct mem_cgroup *memcg = mem_cgroup_from_cont(cgrp);
	struct mem_cgroup_thresholds *thresholds;
	struct mem_cgroup_threshold_ary *new;
	int type = MEMFILE_TYPE(cft->private);
	u64 usage;
	int i, j, size;
	mutex_lock(&memcg->thresholds_lock);
	if (type == _MEM)
		thresholds = &memcg->thresholds;
	else if (type == _MEMSWAP)
		thresholds = &memcg->memsw_thresholds;
	else
		BUG();
	BUG_ON(!thresholds);
	usage = mem_cgroup_usage(memcg, type == _MEMSWAP);
	__mem_cgroup_threshold(memcg, type == _MEMSWAP);
	size = 0;
	for (i = 0; i < thresholds->primary->size; i++) {
		if (thresholds->primary->entries[i].eventfd != eventfd)
			size++;
	}
	new = thresholds->spare;
	if (!size) {
		kfree(new);
		new = NULL;
		goto swap_buffers;
	}
	new->size = size;
	new->current_threshold = -1;
	for (i = 0, j = 0; i < thresholds->primary->size
```
```c
// [CVE-2012-1146 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
static void mem_cgroup_usage_unregister_event(struct cgroup *cgrp,
	struct cftype *cft, struct eventfd_ctx *eventfd)
{
	struct mem_cgroup *memcg = mem_cgroup_from_cont(cgrp);
	struct mem_cgroup_thresholds *thresholds;
	struct mem_cgroup_threshold_ary *new;
	int type = MEMFILE_TYPE(cft->private);
	u64 usage;
	int i, j, size;
	mutex_lock(&memcg->thresholds_lock);
	if (type == _MEM)
		thresholds = &memcg->thresholds;
	else if (type == _MEMSWAP)
		thresholds = &memcg->memsw_thresholds;
	else
		BUG();
	BUG_ON(!thresholds);
	if (!thresholds->primary)
```

---

### [CVE-2020-15204 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [CVE-2020-15204 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
void Compute(OpKernelContext* ctx) override {
    const Tensor& val = ctx->input(0);
    int64 id = ctx->session_state()->GetNewId();
    TensorStore::TensorAndKey tk{val, id, requested_device()};
    OP_REQUIRES_OK(ctx, ctx->tensor_store()->AddTensor(name(), tk));
    Tensor* handle = nullptr;
    OP_REQUIRES_OK(ctx, ctx->allocate_output(0, TensorShape({}), &handle));
    if (ctx->expected_output_dtype(0) == DT_RESOURCE) {
      ResourceHandle resource_handle = MakeResourceHandle<Tensor>(
          ctx, SessionState::kTensorHandleResourceTypeName,
          tk.GetHandle(name()));
      resource_handle.set_maybe_type_name(
          SessionState::kTensorHandleResourceTypeName);
      handle->scalar<ResourceHandle>()() = resource_handle;
    } else {
      handle->flat<tstring>().setConstant(tk.GetHandle(name()));
    }
  }
```
```c++
// [CVE-2020-15204 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
void Compute(OpKernelContext* ctx) override {
    const Tensor& val = ctx->input(0);
    auto session_state = ctx->session_state();
    OP_REQUIRES(ctx, session_state != nullptr,
                errors::FailedPrecondition(
                    "GetSessionHandle called on null session state"));
    int64 id = session_state->GetNewId();
    TensorStore::TensorAndKey tk{val, id, requested_device()};
    OP_REQUIRES_OK(ctx, ctx->tensor_store()->AddTensor(name(), tk));
    Tensor* handle = nullptr;
    OP_REQUIRES_OK(ctx, ctx->allocate_output(0, Tens
```

---

### [CVE-2017-5970 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2017-5970 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
void ipv4_pktinfo_prepare(const struct sock *sk, struct sk_buff *skb)
{
	struct in_pktinfo *pktinfo = PKTINFO_SKB_CB(skb);
	bool prepare = (inet_sk(sk)->cmsg_flags & IP_CMSG_PKTINFO) ||
		       ipv6_sk_rxinfo(sk);
	if (prepare && skb_rtable(skb)) {
		if (pktinfo->ipi_ifindex == LOOPBACK_IFINDEX)
			pktinfo->ipi_ifindex = inet_iif(skb);
		pktinfo->ipi_spec_dst.s_addr = fib_compute_spec_dst(skb);
	} else {
		pktinfo->ipi_ifindex = 0;
		pktinfo->ipi_spec_dst.s_addr = 0;
	}
	skb_dst_drop(skb);
}
```
```c
// [CVE-2017-5970 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
void ipv4_pktinfo_prepare(const struct sock *sk, struct sk_buff *skb)
{
	struct in_pktinfo *pktinfo = PKTINFO_SKB_CB(skb);
	bool prepare = (inet_sk(sk)->cmsg_flags & IP_CMSG_PKTINFO) ||
		       ipv6_sk_rxinfo(sk);
	if (prepare && skb_rtable(skb)) {
		if (pktinfo->ipi_ifindex == LOOPBACK_IFINDEX)
			pktinfo->ipi_ifindex = inet_iif(skb);
		pktinfo->ipi_spec_dst.s_addr = fib_compute_spec_dst(skb);
	} else {
		pktinfo->ipi_ifindex = 0;
		pktinfo->ipi_spec_dst.s_addr = 0;
	}
	if (unlikely(IPCB(skb)->opt.optlen))
		skb_dst_force(skb);
	else
		skb_ds
```

---

### [CVE-2018-7191 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2018-7191 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
static int dev_get_valid_name(struct net *net,
			      struct net_device *dev,
			      const char *name)
{
	BUG_ON(!net);
	if (!dev_valid_name(name))
		return -EINVAL;
	if (strchr(name, '%'))
		return dev_alloc_name_ns(net, dev, name);
	else if (__dev_get_by_name(net, name))
		return -EEXIST;
	else if (dev->name != name)
		strlcpy(dev->name, name, IFNAMSIZ);
	return 0;
}
```
```c
// [CVE-2018-7191 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
int dev_get_valid_name(struct net *net, struct net_device *dev,
		       const char *name)
{
	BUG_ON(!net);
	if (!dev_valid_name(name))
		return -EINVAL;
	if (strchr(name, '%'))
		return dev_alloc_name_ns(net, dev, name);
	else if (__dev_get_by_name(net, name))
		return -EEXIST;
	else if (dev->name != name)
		strlcpy(dev->name, name, IFNAMSIZ);
	return 0;
}
```

---

### [CVE-2020-16588 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [CVE-2020-16588 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
generatePreview (const char inFileName[],
		 float exposure,
		 int previewWidth,
		 int &previewHeight,
		 Array2D <PreviewRgba> &previewPixels)
{
    RgbaInputFile in (inFileName);
    Box2i dw = in.dataWindow();
    float a = in.pixelAspectRatio();
    int w = dw.max.x - dw.min.x + 1;
    int h = dw.max.y - dw.min.y + 1;
    Array2D <Rgba> pixels (h, w);
    in.setFrameBuffer (ComputeBasePointer (&pixels[0][0], dw), 1, w);
    in.readPixels (dw.min.y, dw.max.y);
    previewHeight = max (int (h / (w * a) * previewWidth + .5f), 1);
    previewPixels.resizeErase (previewHeight, previewWidth);
    float fx = (previewWidth  > 0)? (float (w - 1) / (previewWidth  - 1)): 1;
    float fy = (previewHeight > 0)? (float (h - 1) / (previewHeight - 1)): 1;
    float m  = Math<float>::pow (2.f, IMATH_NAMESPACE::clamp (exposure + 2.47393f, -20.f, 20.f));
    for (int y = 0; y < previewHeight; ++y)
    {
	for (int x = 0; x < previewWidth; ++x)
	{
	  
```
```c++
// [CVE-2020-16588 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
generatePreview (const char inFileName[],
		 float exposure,
		 int previewWidth,
		 int &previewHeight,
		 Array2D <PreviewRgba> &previewPixels)
{
    RgbaInputFile in (inFileName);
    Box2i dw = in.dataWindow();
    float a = in.pixelAspectRatio();
    int w = dw.max.x - dw.min.x + 1;
    int h = dw.max.y - dw.min.y + 1;
    Array2D <Rgba> pixels (h, w);
    in.setFrameBuffer (ComputeBasePointer (&pixels[0][0], dw), 1, w);
    in.readPixels (dw.min.y, dw.max.y);
    previewHeight = max (int (h / (w * a) * previewWidth + .5f), 1);
    preview
```

---

### [CVE-2017-14642 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [CVE-2017-14642 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
AP4_HdlrAtom::AP4_HdlrAtom(AP4_UI32        size,
                           AP4_UI08        version,
                           AP4_UI32        flags,
                           AP4_ByteStream& stream) :
    AP4_Atom(AP4_ATOM_TYPE_HDLR, size, version, flags)
{
    AP4_UI32 predefined;
    stream.ReadUI32(predefined);
    stream.ReadUI32(m_HandlerType);
    stream.ReadUI32(m_Reserved[0]);
    stream.ReadUI32(m_Reserved[1]);
    stream.ReadUI32(m_Reserved[2]);
    int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
    if (name_size == 0) return;
    char* name = new char[name_size+1];
    stream.Read(name, name_size);
    name[name_size] = '\0';
    if (name[0] == name_size-1) {
        m_HandlerName = name+1;
    } else {
        m_HandlerName = name;
    }
    delete[] name;
}
```
```c++
// [CVE-2017-14642 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
AP4_HdlrAtom::AP4_HdlrAtom(AP4_UI32        size,
                           AP4_UI08        version,
                           AP4_UI32        flags,
                           AP4_ByteStream& stream) :
    AP4_Atom(AP4_ATOM_TYPE_HDLR, size, version, flags)
{
    AP4_UI32 predefined;
    stream.ReadUI32(predefined);
    stream.ReadUI32(m_HandlerType);
    stream.ReadUI32(m_Reserved[0]);
    stream.ReadUI32(m_Reserved[1]);
    stream.ReadUI32(m_Reserved[2]);
    if (size < AP4_FULL_ATOM_HEADER_SIZE+20) return;
    AP4_UI32 name_size = size-(AP4
```

---

### [CVE-2017-9211 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2017-9211 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
static int crypto_skcipher_init_tfm(struct crypto_tfm *tfm)
{
	struct crypto_skcipher *skcipher = __crypto_skcipher_cast(tfm);
	struct skcipher_alg *alg = crypto_skcipher_alg(skcipher);
	if (tfm->__crt_alg->cra_type == &crypto_blkcipher_type)
		return crypto_init_skcipher_ops_blkcipher(tfm);
	if (tfm->__crt_alg->cra_type == &crypto_ablkcipher_type ||
	    tfm->__crt_alg->cra_type == &crypto_givcipher_type)
		return crypto_init_skcipher_ops_ablkcipher(tfm);
	skcipher->setkey = alg->setkey;
	skcipher->encrypt = alg->encrypt;
	skcipher->decrypt = alg->decrypt;
	skcipher->ivsize = alg->ivsize;
	skcipher->keysize = alg->max_keysize;
	if (alg->exit)
		skcipher->base.exit = crypto_skcipher_exit_tfm;
	if (alg->init)
		return alg->init(skcipher);
	return 0;
}
```
```c
// [CVE-2017-9211 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
static int crypto_skcipher_init_tfm(struct crypto_tfm *tfm)
{
	struct crypto_skcipher *skcipher = __crypto_skcipher_cast(tfm);
	struct skcipher_alg *alg = crypto_skcipher_alg(skcipher);
	if (tfm->__crt_alg->cra_type == &crypto_blkcipher_type)
		return crypto_init_skcipher_ops_blkcipher(tfm);
	if (tfm->__crt_alg->cra_type == &crypto_ablkcipher_type ||
	    tfm->__crt_alg->cra_type == &crypto_givcipher_type)
		return crypto_init_skcipher_ops_ablkcipher(tfm);
	skcipher->setkey = skcipher_setkey;
	skcipher->encrypt = alg->encrypt;
	skcipher->decryp
```

---

### [CVE-2015-8956 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2015-8956 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
static int rfcomm_sock_bind(struct socket *sock, struct sockaddr *addr, int addr_len)
{
	struct sockaddr_rc *sa = (struct sockaddr_rc *) addr;
	struct sock *sk = sock->sk;
	int chan = sa->rc_channel;
	int err = 0;
	BT_DBG("sk %p %pMR", sk, &sa->rc_bdaddr);
	if (!addr || addr->sa_family != AF_BLUETOOTH)
		return -EINVAL;
	lock_sock(sk);
	if (sk->sk_state != BT_OPEN) {
		err = -EBADFD;
		goto done;
	}
	if (sk->sk_type != SOCK_STREAM) {
		err = -EINVAL;
		goto done;
	}
	write_lock(&rfcomm_sk_list.lock);
	if (chan && __rfcomm_get_listen_sock_by_addr(chan, &sa->rc_bdaddr)) {
		err = -EADDRINUSE;
	} else {
		bacpy(&rfcomm_pi(sk)->src, &sa->rc_bdaddr);
		rfcomm_pi(sk)->channel = chan;
		sk->sk_state = BT_BOUND;
	}
	write_unlock(&rfcomm_sk_list.lock);
done:
	release_sock(sk);
	return err;
}
```
```c
// [CVE-2015-8956 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
static int rfcomm_sock_bind(struct socket *sock, struct sockaddr *addr, int addr_len)
{
	struct sockaddr_rc sa;
	struct sock *sk = sock->sk;
	int len, err = 0;
	if (!addr || addr->sa_family != AF_BLUETOOTH)
		return -EINVAL;
	memset(&sa, 0, sizeof(sa));
	len = min_t(unsigned int, sizeof(sa), addr_len);
	memcpy(&sa, addr, len);
	BT_DBG("sk %p %pMR", sk, &sa.rc_bdaddr);
	lock_sock(sk);
	if (sk->sk_state != BT_OPEN) {
		err = -EBADFD;
		goto done;
	}
	if (sk->sk_type != SOCK_STREAM) {
		err = -EINVAL;
		goto done;
	}
	write_lock(&rfcomm_sk_list.lo
```

---

### [CVE-2016-8646 | Language: C | CWE-476 (NULL Pointer Dereference)]
```c
// [CVE-2016-8646 | Language: C | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
static int hash_accept(struct socket *sock, struct socket *newsock, int flags)
{
	struct sock *sk = sock->sk;
	struct alg_sock *ask = alg_sk(sk);
	struct hash_ctx *ctx = ask->private;
	struct ahash_request *req = &ctx->req;
	char state[crypto_ahash_statesize(crypto_ahash_reqtfm(req))];
	struct sock *sk2;
	struct alg_sock *ask2;
	struct hash_ctx *ctx2;
	int err;
	err = crypto_ahash_export(req, state);
	if (err)
		return err;
	err = af_alg_accept(ask->parent, newsock);
	if (err)
		return err;
	sk2 = newsock->sk;
	ask2 = alg_sk(sk2);
	ctx2 = ask2->private;
	ctx2->more = 1;
	err = crypto_ahash_import(&ctx2->req, state);
	if (err) {
		sock_orphan(sk2);
		sock_put(sk2);
	}
	return err;
}
```
```c
// [CVE-2016-8646 | Language: C | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
static int hash_accept(struct socket *sock, struct socket *newsock, int flags)
{
	struct sock *sk = sock->sk;
	struct alg_sock *ask = alg_sk(sk);
	struct hash_ctx *ctx = ask->private;
	struct ahash_request *req = &ctx->req;
	char state[crypto_ahash_statesize(crypto_ahash_reqtfm(req))];
	struct sock *sk2;
	struct alg_sock *ask2;
	struct hash_ctx *ctx2;
	bool more;
	int err;
	lock_sock(sk);
	more = ctx->more;
	err = more ? crypto_ahash_export(req, state) : 0;
	release_sock(sk);
	if (err)
		return err;
	err = af_alg_accept(ask->parent, newsock);
	
```

---

### [CVE-2017-12474 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [CVE-2017-12474 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
AP4_AvccAtom::InspectFields(AP4_AtomInspector& inspector)
{
    inspector.AddField("Configuration Version", m_ConfigurationVersion);
    const char* profile_name = GetProfileName(m_Profile);
    if (profile_name) {
        inspector.AddField("Profile", profile_name);
    } else {
        inspector.AddField("Profile", m_Profile);
    }
    inspector.AddField("Profile Compatibility", m_ProfileCompatibility, AP4_AtomInspector::HINT_HEX);
    inspector.AddField("Level", m_Level);
    inspector.AddField("NALU Length Size", m_NaluLengthSize);
    for (unsigned int i=0; i<m_SequenceParameters.ItemCount(); i++) {
        inspector.AddField("Sequence Parameter", m_SequenceParameters[i].GetData(), m_SequenceParameters[i].GetDataSize());
    }
    for (unsigned int i=0; i<m_SequenceParameters.ItemCount(); i++) {
        inspector.AddField("Picture Parameter", m_PictureParameters[i].GetData(), m_PictureParameters[i].GetDataSize());
    }
    return
```
```c++
// [CVE-2017-12474 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
AP4_AvccAtom::InspectFields(AP4_AtomInspector& inspector)
{
    inspector.AddField("Configuration Version", m_ConfigurationVersion);
    const char* profile_name = GetProfileName(m_Profile);
    if (profile_name) {
        inspector.AddField("Profile", profile_name);
    } else {
        inspector.AddField("Profile", m_Profile);
    }
    inspector.AddField("Profile Compatibility", m_ProfileCompatibility, AP4_AtomInspector::HINT_HEX);
    inspector.AddField("Level", m_Level);
    inspector.AddField("NALU Length Size", m_NaluLengthSize);
    for
```

---

### [CVE-2020-13775 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [CVE-2020-13775 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
TEST_F(ZNCTest, AwayNotify) {
    auto znc = Run();
    auto ircd = ConnectIRCd();
    auto client = ConnectClient();
    client.Write("CAP LS");
    client.Write("PASS :hunter2");
    client.Write("NICK nick");
    client.Write("USER user/test x x :x");
    QByteArray cap_ls;
    client.ReadUntilAndGet(" LS :", cap_ls);
    ASSERT_THAT(cap_ls.toStdString(), AllOf(HasSubstr("cap-notify"), Not(HasSubstr("away-notify"))));
    client.Write("CAP REQ :cap-notify");
    client.ReadUntil("ACK :cap-notify");
    client.Write("CAP END");
    client.ReadUntil(" 001 ");
    ircd.ReadUntil("USER");
    ircd.Write("CAP user LS :away-notify");
    ircd.ReadUntil("CAP REQ :away-notify");
    ircd.Write("CAP user ACK :away-notify");
    ircd.ReadUntil("CAP END");
    ircd.Write(":server 001 user :welcome");
    client.ReadUntil("CAP user NEW :away-notify");
    client.Write("CAP REQ :away-notify");
    client.ReadUntil("ACK :away-notify");
    ircd.Wr
```
```c++
// [CVE-2020-13775 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
TEST_F(ZNCTest, AwayNotify) {
    auto znc = Run();
    auto ircd = ConnectIRCd();
    auto client = ConnectClient();
    client.Write("CAP LS");
    client.Write("PASS :hunter2");
    client.Write("NICK nick");
    client.Write("USER user/test x x :x");
    QByteArray cap_ls;
    client.ReadUntilAndGet(" LS :", cap_ls);
    ASSERT_THAT(cap_ls.toStdString(),
                AllOf(HasSubstr("cap-notify"), Not(HasSubstr("away-notify"))));
    client.Write("CAP REQ :cap-notify");
    client.ReadUntil("ACK :cap-notify");
    client.Write("CAP END")
```

---

### [DPO-1122 | Language: C++ | CWE-476 (NULL Pointer Dereference)]
```c++
// [DPO-1122 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - VULNERABLE PATTERN
#include <iostream>
class MyClass {
public:
    int* myPointer;
};
int main() {
    MyClass obj;
    std::cout << "Value of myPointer before initialization: " << *obj.myPointer << std::endl;
    *obj.myPointer = 10;
    std::cout << "Value of myPointer after initialization: " << *obj.myPointer << std::endl;
    return 0;
}
```
```c++
// [DPO-1122 | Language: C++ | CWE-476 (NULL Pointer Dereference)] - PATCHED SAFE PATTERN
#include <iostream>
class MyClass {
public:
    int* myPointer;
    MyClass() : myPointer(nullptr) {}
    ~MyClass() { delete myPointer; }
};
int main() {
    MyClass obj;
    std::cout << "Value of myPointer before initialization: " << obj.myPointer << std::endl;
    obj.myPointer = new int(10);
    std::cout << "Value of myPointer after initialization: " << *obj.myPointer << std::endl;
    delete obj.myPointer;
    obj.myPointer = nullptr;
    return 0;
}
```

---

### [CVE-2018-1091 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2018-1091 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static void flush_tmregs_to_thread(struct task_struct *tsk)
{
	if (tsk != current)
		return;
	if (MSR_TM_SUSPENDED(mfmsr())) {
		tm_reclaim_current(TM_CAUSE_SIGNAL);
	} else {
		tm_enable();
		tm_save_sprs(&(tsk->thread));
	}
}
```
```c
// [CVE-2018-1091 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static void flush_tmregs_to_thread(struct task_struct *tsk)
{
	if ((!cpu_has_feature(CPU_FTR_TM)) || (tsk != current))
		return;
	if (MSR_TM_SUSPENDED(mfmsr())) {
		tm_reclaim_current(TM_CAUSE_SIGNAL);
	} else {
		tm_enable();
		tm_save_sprs(&(tsk->thread));
	}
}
```

---

### [MITRE-0002 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0002 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
char * copy_input(char *user_supplied_string){
                        int i, dst_index;char *dst_buf = (char*)malloc(4*sizeof(char) * MAX_SIZE);if ( MAX_SIZE <= strlen(user_supplied_string) ){die("user string too long, die evil hacker!");}dst_index = 0;for ( i = 0; i < strlen(user_supplied_string); i++ ){
                              if( '&' == user_supplied_string[i] ){dst_buf[dst_index++] = '&';dst_buf[dst_index++] = 'a';dst_buf[dst_index++] = 'm';dst_buf[dst_index++] = 'p';dst_buf[dst_index++] = ';';}else if ('<' == user_supplied_string[i] ){
                                 }else dst_buf[dst_index++] = user_supplied_string[i];
                           }return dst_buf;
                     }
```

---

### [CVE-2020-8905 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2020-8905 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
ssize_t enc_untrusted_recvfrom(int sockfd, void *buf, size_t len, int flags,
                               struct sockaddr *src_addr, socklen_t *addrlen) {
  int klinux_flags = TokLinuxRecvSendFlag(flags);
  if (klinux_flags == 0 && flags != 0) {
    errno = EINVAL;
    return -1;
  }
  MessageWriter input;
  input.Push<int>(sockfd);
  input.Push<uint64_t>(len);
  input.Push<int>(klinux_flags);
  MessageReader output;
  const auto status = NonSystemCallDispatcher(
      ::asylo::host_call::kRecvFromHandler, &input, &output);
  CheckStatusAndParamCount(status, output, "enc_untrusted_recvfrom", 4);
  int result = output.next<int>();
  int klinux_errno = output.next<int>();
  if (result == -1) {
    errno = FromkLinuxErrorNumber(klinux_errno);
    return result;
  }
  auto buffer_received = output.next();
  memcpy(buf, buffer_received.data(), len);
  if (src_addr != nullptr && addrlen != nullptr) {
    auto klinux_sockaddr_buf = output.ne
```
```c++
// [CVE-2020-8905 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
ssize_t enc_untrusted_recvfrom(int sockfd, void *buf, size_t len, int flags,
                               struct sockaddr *src_addr, socklen_t *addrlen) {
  int klinux_flags = TokLinuxRecvSendFlag(flags);
  if (klinux_flags == 0 && flags != 0) {
    errno = EINVAL;
    return -1;
  }
  MessageWriter input;
  input.Push<int>(sockfd);
  input.Push<uint64_t>(len);
  input.Push<int>(klinux_flags);
  MessageReader output;
  const auto status = NonSystemCallDispatcher(
      ::asylo::host_call::kRecvFromHandler, &input, &output);
  CheckStatusAndPa
```

---

### [MITRE-0004 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0004 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int getValueFromArray(int *array, int len, int index) {
                           int value;
                           if (index < len) {
                                 value = array[index];
                           }
                           else {printf("Value is: %d\n", array[index]);value = -1;}
                           return value;
                     }
```
```c
// [MITRE-0004 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
...
                     if (index >= 0 && index < len) {
                     ...
```

---

### [CVE-2015-4002 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2015-4002 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static void oz_usb_handle_ep_data(struct oz_usb_ctx *usb_ctx,
	struct oz_usb_hdr *usb_hdr, int len)
{
	struct oz_data *data_hdr = (struct oz_data *)usb_hdr;
	switch (data_hdr->format) {
	case OZ_DATA_F_MULTIPLE_FIXED: {
			struct oz_multiple_fixed *body =
				(struct oz_multiple_fixed *)data_hdr;
			u8 *data = body->data;
			int n;
			if (!body->unit_size)
				break;
			n = (len - sizeof(struct oz_multiple_fixed)+1)
				/ body->unit_size;
			while (n--) {
				oz_hcd_data_ind(usb_ctx->hport, body->endpoint,
					data, body->unit_size);
				data += body->unit_size;
			}
		}
		break;
	case OZ_DATA_F_ISOC_FIXED: {
			struct oz_isoc_fixed *body =
				(struct oz_isoc_fixed *)data_hdr;
			int data_len = len-sizeof(struct oz_isoc_fixed)+1;
			int unit_size = body->unit_size;
			u8 *data = body->data;
			int count;
			int i;
			if (!unit_size)
				break;
			count = data_len/unit_size;
			for (i = 0; i < count; i++) {
				oz_hcd_data_ind(usb_ctx-
```
```c
// [CVE-2015-4002 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static void oz_usb_handle_ep_data(struct oz_usb_ctx *usb_ctx,
	struct oz_usb_hdr *usb_hdr, int len)
{
	struct oz_data *data_hdr = (struct oz_data *)usb_hdr;
	switch (data_hdr->format) {
	case OZ_DATA_F_MULTIPLE_FIXED: {
			struct oz_multiple_fixed *body =
				(struct oz_multiple_fixed *)data_hdr;
			u8 *data = body->data;
			unsigned int n;
			if (!body->unit_size ||
				len < sizeof(struct oz_multiple_fixed) - 1)
				break;
			n = (len - (sizeof(struct oz_multiple_fixed) - 1))
				/ body->unit_size;
			while (n--) {
				oz_hcd_data_ind(usb_ctx
```

---

### [CVE-2018-6758 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2018-6758 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
char *uwsgi_expand_path(char *dir, int dir_len, char *ptr) {
	char src[PATH_MAX + 1];
	memcpy(src, dir, dir_len);
	src[dir_len] = 0;
	char *dst = ptr;
	if (!dst)
		dst = uwsgi_malloc(PATH_MAX + 1);
	if (!realpath(src, dst)) {
		uwsgi_error_realpath(src);
		if (!ptr)
			free(dst);
		return NULL;
	}
	return dst;
}
```
```c++
// [CVE-2018-6758 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
char *uwsgi_expand_path(char *dir, int dir_len, char *ptr) {
	if (dir_len > PATH_MAX)
	{
		uwsgi_log("invalid path size: %d (max %d)\n", dir_len, PATH_MAX);
		return NULL;
	}
	char *src = uwsgi_concat2n(dir, dir_len, "", 0);
	char *dst = ptr;
	if (!dst)
		dst = uwsgi_malloc(PATH_MAX + 1);
	if (!realpath(src, dst)) {
		uwsgi_error_realpath(src);
		if (!ptr)
			free(dst);
		free(src);
		return NULL;
	}
	free(src);
	return dst;
}
```

---

### [CVE-2021-28874 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2021-28874 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
String UTF16BEDecoder::to_utf8(const StringView& input)
{
    StringBuilder builder(input.length() / 2);
    for (size_t i = 0; i < input.length(); i += 2) {
        u16 code_point = (input[i] << 8) | input[i + 1];
        builder.append_code_point(code_point);
    }
    return builder.to_string();
}
```
```c++
// [CVE-2021-28874 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
String UTF16BEDecoder::to_utf8(const StringView& input)
{
    StringBuilder builder(input.length() / 2);
    size_t utf16_length = input.length() - (input.length() % 2);
    for (size_t i = 0; i < utf16_length; i += 2) {
        u16 code_point = (input[i] << 8) | input[i + 1];
        builder.append_code_point(code_point);
    }
    return builder.to_string();
}
```

---

### [MITRE-0008 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0008 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
...
                        struct hostent *clienthp;char hostname[MAX_LEN];
                                 int clientlen = sizeof(struct sockaddr_in);int clientsocket = accept(serversocket, (struct sockaddr *)&clientaddr, &clientlen);
                                 if (clientsocket >= 0) {
                                    clienthp = gethostbyaddr((char*) &clientaddr.sin_addr.s_addr, sizeof(clientaddr.sin_addr.s_addr), AF_INET);strcpy(hostname, clienthp->h_name);logOutput("Accepted client connection from host ", hostname);
                                 }
                           }close(serversocket);
                     ...
```

---

### [MITRE-0116 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0116 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int id_sequence[3];
                     id_sequence[0] = 123;id_sequence[1] = 234;id_sequence[2] = 345;id_sequence[3] = 456;
```

---

### [MITRE-0001 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0001 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
void host_lookup(char *user_supplied_addr){
                        struct hostent *hp;in_addr_t *addr;char hostname[64];in_addr_t inet_addr(const char *cp);
                           validate_addr_form(user_supplied_addr);addr = inet_addr(user_supplied_addr);hp = gethostbyaddr( addr, sizeof(struct in_addr), AF_INET);strcpy(hostname, hp->h_name);
                     }
```

---

### [CVE-2021-27343 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2021-27343 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static bool MR_primality_test(UnsignedBigInteger n, const Vector<UnsignedBigInteger, 256>& tests)
{
    ASSERT(!(n < 4));
    auto predecessor = n.minus({ 1 });
    auto d = predecessor;
    size_t r = 0;
    {
        auto div_result = d.divided_by(2);
        while (div_result.remainder == 0) {
            d = div_result.quotient;
            div_result = d.divided_by(2);
            ++r;
        }
    }
    if (r == 0) {
        return n == 2;
    }
    for (auto a : tests) {
        ASSERT(a < n);
        auto x = ModularPower(a, d, n);
        if (x == 1 || x == predecessor)
            continue;
        bool skip_this_witness = false;
        for (size_t i = 0; i < r - 1; ++i) {
            x = ModularPower(x, 2, n);
            if (x == predecessor) {
                skip_this_witness = true;
                break;
            }
        }
        if (skip_this_witness)
            continue;
        return false;
    }
    return 
```
```c++
// [CVE-2021-27343 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static bool MR_primality_test(UnsignedBigInteger n, const Vector<UnsignedBigInteger, 256>& tests)
{
    ASSERT(!(n < 4));
    auto predecessor = n.minus({ 1 });
    auto d = predecessor;
    size_t r = 0;
    {
        auto div_result = d.divided_by(2);
        while (div_result.remainder == 0) {
            d = div_result.quotient;
            div_result = d.divided_by(2);
            ++r;
        }
    }
    if (r == 0) {
        return n == 2;
    }
    for (auto& a : tests) {
        ASSERT(a < n);
        auto x = ModularPower(a, d, n);
  
```

---

### [MITRE-0007 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0007 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
char buf[24];printf("Please enter your name and press <Enter>\n");gets(buf);...}
```

---

### [CVE-2011-5327 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2011-5327 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
struct se_portal_group *tcm_loop_make_naa_tpg(
	struct se_wwn *wwn,
	struct config_group *group,
	const char *name)
{
	struct tcm_loop_hba *tl_hba = container_of(wwn,
			struct tcm_loop_hba, tl_hba_wwn);
	struct tcm_loop_tpg *tl_tpg;
	char *tpgt_str, *end_ptr;
	int ret;
	unsigned short int tpgt;
	tpgt_str = strstr(name, "tpgt_");
	if (!tpgt_str) {
		printk(KERN_ERR "Unable to locate \"tpgt_#\" directory"
				" group\n");
		return ERR_PTR(-EINVAL);
	}
	tpgt_str += 5;
	tpgt = (unsigned short int) simple_strtoul(tpgt_str, &end_ptr, 0);
	if (tpgt > TL_TPGS_PER_HBA) {
		printk(KERN_ERR "Passed tpgt: %hu exceeds TL_TPGS_PER_HBA:"
				" %u\n", tpgt, TL_TPGS_PER_HBA);
		return ERR_PTR(-EINVAL);
	}
	tl_tpg = &tl_hba->tl_hba_tpgs[tpgt];
	tl_tpg->tl_hba = tl_hba;
	tl_tpg->tl_tpgt = tpgt;
	ret = core_tpg_register(&tcm_loop_fabric_configfs->tf_ops,
			wwn, &tl_tpg->tl_se_tpg, tl_tpg,
			TRANSPORT_TPG_TYPE_NORMAL);
	if (ret < 0)
		return ERR_PTR(-ENO
```
```c
// [CVE-2011-5327 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
struct se_portal_group *tcm_loop_make_naa_tpg(
	struct se_wwn *wwn,
	struct config_group *group,
	const char *name)
{
	struct tcm_loop_hba *tl_hba = container_of(wwn,
			struct tcm_loop_hba, tl_hba_wwn);
	struct tcm_loop_tpg *tl_tpg;
	char *tpgt_str, *end_ptr;
	int ret;
	unsigned short int tpgt;
	tpgt_str = strstr(name, "tpgt_");
	if (!tpgt_str) {
		printk(KERN_ERR "Unable to locate \"tpgt_#\" directory"
				" group\n");
		return ERR_PTR(-EINVAL);
	}
	tpgt_str += 5;
	tpgt = (unsigned short int) simple_strtoul(tpgt_str, &end_ptr, 0);
	if (tpgt >
```

---

### [CVE-2019-3563 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2019-3563 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int64_t LineBasedFrameDecoder::findEndOfLine(IOBufQueue& buf) {
  Cursor c(buf.front());
  for (uint32_t i = 0; i < maxLength_ && i < buf.chainLength(); i++) {
    auto b = c.read<char>();
    if (b == '\n' && terminatorType_ != TerminatorType::CARRIAGENEWLINE) {
      return i;
    } else if (terminatorType_ != TerminatorType::NEWLINE &&
               b == '\r' && !c.isAtEnd() && c.read<char>() == '\n') {
      return i;
    }
  }
  return -1;
}
```
```c++
// [CVE-2019-3563 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
int64_t LineBasedFrameDecoder::findEndOfLine(IOBufQueue& buf) {
  Cursor c(buf.front());
  for (uint32_t i = 0; i < maxLength_ && i < buf.chainLength(); i++) {
    auto b = c.read<char>();
    if (b == '\n' && terminatorType_ != TerminatorType::CARRIAGENEWLINE) {
      return i;
    } else if (
        terminatorType_ != TerminatorType::NEWLINE && b == '\r' &&
        !c.isAtEnd() && *c.peekBytes().data() == '\n') {
      return i;
    }
  }
  return -1;
}
```

---

### [CVE-2018-1068 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2018-1068 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static int ebt_size_mwt(struct compat_ebt_entry_mwt *match32,
			unsigned int size_left, enum compat_mwt type,
			struct ebt_entries_buf_state *state, const void *base)
{
	int growth = 0;
	char *buf;
	if (size_left == 0)
		return 0;
	buf = (char *) match32;
	while (size_left >= sizeof(*match32)) {
		struct ebt_entry_match *match_kern;
		int ret;
		match_kern = (struct ebt_entry_match *) state->buf_kern_start;
		if (match_kern) {
			char *tmp;
			tmp = state->buf_kern_start + state->buf_kern_offset;
			match_kern = (struct ebt_entry_match *) tmp;
		}
		ret = ebt_buf_add(state, buf, sizeof(*match32));
		if (ret < 0)
			return ret;
		size_left -= sizeof(*match32);
		ret = ebt_buf_add_pad(state, ebt_compat_entry_padsize());
		if (ret < 0)
			return ret;
		if (match32->match_size > size_left)
			return -EINVAL;
		size_left -= match32->match_size;
		ret = compat_mtw_from_user(match32, type, state, base);
		if (ret < 0)
			return ret;
		if (WA
```
```c
// [CVE-2018-1068 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static int ebt_size_mwt(struct compat_ebt_entry_mwt *match32,
			unsigned int size_left, enum compat_mwt type,
			struct ebt_entries_buf_state *state, const void *base)
{
	int growth = 0;
	char *buf;
	if (size_left == 0)
		return 0;
	buf = (char *) match32;
	while (size_left >= sizeof(*match32)) {
		struct ebt_entry_match *match_kern;
		int ret;
		match_kern = (struct ebt_entry_match *) state->buf_kern_start;
		if (match_kern) {
			char *tmp;
			tmp = state->buf_kern_start + state->buf_kern_offset;
			match_kern = (struct ebt_entry_match *) tmp
```

---

### [MITRE-0003 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0003 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int main (int argc, char **argv) {char *items[] = {"boat", "car", "truck", "train"};int index = GetUntrustedOffset();printf("You selected %s\n", items[index-1]);}
```

---

### [CVE-2017-5581 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2017-5581 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
void ModifiablePixelBuffer::fillRect(const Rect& r, const void* pix)
{
  int stride;
  U8 *buf;
  int w, h, b;
  w = r.width();
  h = r.height();
  b = format.bpp/8;
  if (h == 0)
    return;
  buf = getBufferRW(r, &stride);
  if (b == 1) {
    while (h--) {
      memset(buf, *(const U8*)pix, w);
      buf += stride * b;
    }
  } else {
    U8 *start;
    int w1;
    start = buf;
    w1 = w;
    while (w1--) {
      memcpy(buf, pix, b);
      buf += b;
    }
    buf += (stride - w) * b;
    h--;
    while (h--) {
      memcpy(buf, start, w * b);
      buf += stride * b;
    }
  }
  commitBufferRW(r);
}
```
```c++
// [CVE-2017-5581 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
void ModifiablePixelBuffer::fillRect(const Rect& r, const void* pix)
{
  int stride;
  U8 *buf;
  int w, h, b;
  Rect drect;
  drect = r;
  if (!drect.enclosed_by(getRect())) {
    vlog.error("Destination rect %dx%d at %d,%d exceeds framebuffer %dx%d",
               drect.width(), drect.height(), drect.tl.x, drect.tl.y, width_, height_);
    drect = drect.intersect(getRect());
  }
  if (drect.is_empty())
    return;
  w = drect.width();
  h = drect.height();
  b = format.bpp/8;
  if (h == 0)
    return;
  buf = getBufferRW(drect, &stride);
  i
```

---

### [MITRE-0011 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0011 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
char* trimTrailingWhitespace(char *strMessage, int length) {
                        char *retMessage;char *message = malloc(sizeof(char)*(length+1));
                           char message[length+1];int index;for (index = 0; index < length; index++) {message[index] = strMessage[index];}message[index] = '\0';
                           int len = index-1;while (isspace(message[len])) {message[len] = '\0';len--;}
                           retMessage = message;return retMessage;
                     }
```

---

### [CVE-2020-18750 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2020-18750 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
void CharCodeToUnicode::addMapping(CharCode code, char *uStr, int n,
				   int offset) {
  CharCode oldLen, i;
  Unicode u;
  char uHex[5];
  int j;
  if (code >= mapLen) {
    oldLen = mapLen;
    mapLen = (code + 256) & ~255;
    map = (Unicode *)greallocn(map, mapLen, sizeof(Unicode));
    for (i = oldLen; i < mapLen; ++i) {
      map[i] = 0;
    }
  }
  if (n <= 4) {
    if (sscanf(uStr, "%x", &u) != 1) {
      error(-1, "Illegal entry in ToUnicode CMap");
      return;
    }
    map[code] = u + offset;
  } else {
    if (sMapLen >= sMapSize) {
      sMapSize = sMapSize + 16;
      sMap = (CharCodeToUnicodeString *)
	       greallocn(sMap, sMapSize, sizeof(CharCodeToUnicodeString));
    }
    map[code] = 0;
    sMap[sMapLen].c = code;
    sMap[sMapLen].len = n / 4;
    for (j = 0; j < sMap[sMapLen].len && j < maxUnicodeString; ++j) {
      strncpy(uHex, uStr + j*4, 4);
      uHex[4] = '\0';
      if (sscanf(uHex, "%x", &sMap[sMapLe
```
```c++
// [CVE-2020-18750 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
void CharCodeToUnicode::addMapping(CharCode code, char *uStr, int n,
				   int offset) {
  CharCode oldLen, i;
  Unicode u;
  char uHex[5];
  int j;
  if (code >= mapLen) {
    oldLen = mapLen;
    mapLen = (code + 256) & ~255;
    if (unlikely(code >= mapLen)) {
      error(-1, "Illegal code value in CharCodeToUnicode::addMapping");
      return;
    } else {
      map = (Unicode *)greallocn(map, mapLen, sizeof(Unicode));
      for (i = oldLen; i < mapLen; ++i) {
        map[i] = 0;
      }
    }
  }
  if (n <= 4) {
    if (sscanf(uStr, "%x",
```

---

### [CVE-2020-11958 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2020-11958 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
bool Scanner::fill(size_t need)
{
    if (eof) return false;
    pop_finished_files();
    DASSERT(bot <= tok && tok <= lim);
    size_t free = static_cast<size_t>(tok - bot);
    size_t copy = static_cast<size_t>(lim - tok);
    if (free >= need) {
        memmove(bot, tok, copy);
        shift_ptrs_and_fpos(-static_cast<ptrdiff_t>(free));
    }
    else {
        BSIZE += std::max(BSIZE, need);
        char * buf = new char[BSIZE + YYMAXFILL];
        if (!buf) fatal("out of memory");
        memmove(buf, tok, copy);
        shift_ptrs_and_fpos(buf - bot);
        delete [] bot;
        bot = buf;
        free = BSIZE - copy;
    }
    if (!read(free)) {
        eof = lim;
        memset(lim, 0, YYMAXFILL);
        lim += YYMAXFILL;
    }
    return true;
}
```
```c++
// [CVE-2020-11958 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
bool Scanner::fill(size_t need)
{
    if (eof) return false;
    pop_finished_files();
    DASSERT(bot <= tok && tok <= lim);
    size_t free = static_cast<size_t>(tok - bot);
    size_t copy = static_cast<size_t>(lim - tok);
    if (free >= need) {
        memmove(bot, tok, copy);
        shift_ptrs_and_fpos(-static_cast<ptrdiff_t>(free));
    }
    else {
        BSIZE += std::max(BSIZE, need);
        char * buf = new char[BSIZE + YYMAXFILL];
        if (!buf) fatal("out of memory");
        memmove(buf, tok, copy);
        shift_ptrs_and_fp
```

---

### [CVE-2017-8064 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2017-8064 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
void dvb_usbv2_disconnect(struct usb_interface *intf)
{
	struct dvb_usb_device *d = usb_get_intfdata(intf);
	const char *name = d->name;
	struct device dev = d->udev->dev;
	dev_dbg(&d->udev->dev, "%s: bInterfaceNumber=%d\n", __func__,
			intf->cur_altsetting->desc.bInterfaceNumber);
	if (d->props->exit)
		d->props->exit(d);
	dvb_usbv2_exit(d);
	dev_info(&dev, "%s: '%s' successfully deinitialized and disconnected\n",
			KBUILD_MODNAME, name);
}
```
```c
// [CVE-2017-8064 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
void dvb_usbv2_disconnect(struct usb_interface *intf)
{
	struct dvb_usb_device *d = usb_get_intfdata(intf);
	const char *devname = kstrdup(dev_name(&d->udev->dev), GFP_KERNEL);
	const char *drvname = d->name;
	dev_dbg(&d->udev->dev, "%s: bInterfaceNumber=%d\n", __func__,
			intf->cur_altsetting->desc.bInterfaceNumber);
	if (d->props->exit)
		d->props->exit(d);
	dvb_usbv2_exit(d);
	pr_info("%s: '%s:%s' successfully deinitialized and disconnected\n",
		KBUILD_MODNAME, drvname, devname);
	kfree(devname);
}
```

---

### [CVE-2017-8067 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2017-8067 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static int put_chars(u32 vtermno, const char *buf, int count)
{
	struct port *port;
	struct scatterlist sg[1];
	if (unlikely(early_put_chars))
		return early_put_chars(vtermno, buf, count);
	port = find_port_by_vtermno(vtermno);
	if (!port)
		return -EPIPE;
	sg_init_one(sg, buf, count);
	return __send_to_port(port, sg, 1, count, (void *)buf, false);
}
```
```c
// [CVE-2017-8067 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static int put_chars(u32 vtermno, const char *buf, int count)
{
	struct port *port;
	struct scatterlist sg[1];
	void *data;
	int ret;
	if (unlikely(early_put_chars))
		return early_put_chars(vtermno, buf, count);
	port = find_port_by_vtermno(vtermno);
	if (!port)
		return -EPIPE;
	data = kmemdup(buf, count, GFP_ATOMIC);
	if (!data)
		return -ENOMEM;
	sg_init_one(sg, data, count);
	ret = __send_to_port(port, sg, 1, count, data, false);
	kfree(data);
	return ret;
}
```

---

### [CVE-2016-1583 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2016-1583 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int ecryptfs_privileged_open(struct file **lower_file,
			     struct dentry *lower_dentry,
			     struct vfsmount *lower_mnt,
			     const struct cred *cred)
{
	struct ecryptfs_open_req req;
	int flags = O_LARGEFILE;
	int rc = 0;
	init_completion(&req.done);
	req.lower_file = lower_file;
	req.path.dentry = lower_dentry;
	req.path.mnt = lower_mnt;
	flags |= IS_RDONLY(d_inode(lower_dentry)) ? O_RDONLY : O_RDWR;
	(*lower_file) = dentry_open(&req.path, flags, cred);
	if (!IS_ERR(*lower_file))
		goto out;
	if ((flags & O_ACCMODE) == O_RDONLY) {
		rc = PTR_ERR((*lower_file));
		goto out;
	}
	mutex_lock(&ecryptfs_kthread_ctl.mux);
	if (ecryptfs_kthread_ctl.flags & ECRYPTFS_KTHREAD_ZOMBIE) {
		rc = -EIO;
		mutex_unlock(&ecryptfs_kthread_ctl.mux);
		printk(KERN_ERR "%s: We are in the middle of shutting down; "
		       "aborting privileged request to open lower file\n",
			__func__);
		goto out;
	}
	list_add_tail(&req.kthread_ctl_list, &ecryp
```
```c
// [CVE-2016-1583 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
int ecryptfs_privileged_open(struct file **lower_file,
			     struct dentry *lower_dentry,
			     struct vfsmount *lower_mnt,
			     const struct cred *cred)
{
	struct ecryptfs_open_req req;
	int flags = O_LARGEFILE;
	int rc = 0;
	init_completion(&req.done);
	req.lower_file = lower_file;
	req.path.dentry = lower_dentry;
	req.path.mnt = lower_mnt;
	flags |= IS_RDONLY(d_inode(lower_dentry)) ? O_RDONLY : O_RDWR;
	(*lower_file) = dentry_open(&req.path, flags, cred);
	if (!IS_ERR(*lower_file))
		goto have_file;
	if ((flags & O_ACCMODE) == O_RDONL
```

---

### [CVE-2015-4590 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2015-4590 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
char *QuotedString::extractFrom(char *input, char **endPtr) {
  char firstChar = *input;
  if (!isQuote(firstChar)) {
    return NULL;
  }
  char stopChar = firstChar;
  char *startPtr = input + 1;
  char *readPtr = startPtr;
  char *writePtr = startPtr;
  char c;
  for (;;) {
    c = *readPtr++;
    if (c == '\0') {
      return NULL;
    }
    if (c == stopChar) {
      break;
    }
    if (c == '\\') {
      c = unescapeChar(*readPtr++);
    }
    *writePtr++ = c;
  }
  *writePtr = '\0';
  *endPtr = readPtr;
  return startPtr;
}
```
```c++
// [CVE-2015-4590 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
char *QuotedString::extractFrom(char *input, char **endPtr) {
  char *startPtr = input + 1;
  char *readPtr = startPtr;
  char *writePtr = startPtr;
  char c;
  char firstChar = *input;
  char stopChar = firstChar;
  if (!isQuote(firstChar)) goto ERROR_OPENING_QUOTE_MISSING;
  for (;;) {
    c = *readPtr++;
    if (c == '\0') goto ERROR_CLOSING_QUOTE_MISSING;
    if (c == stopChar) goto SUCCESS;
    if (c == '\\') {
      c = unescapeChar(*readPtr++);
      if (c == '\0') goto ERROR_ESCAPE_SEQUENCE_INTERRUPTED;
    }
    *writePtr++ = c;
  }
SU
```

---

### [CVE-2017-8063 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2017-8063 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static int cxusb_ctrl_msg(struct dvb_usb_device *d,
			  u8 cmd, u8 *wbuf, int wlen, u8 *rbuf, int rlen)
{
	struct cxusb_state *st = d->priv;
	int ret, wo;
	if (1 + wlen > MAX_XFER_SIZE) {
		warn("i2c wr: len=%d is too big!\n", wlen);
		return -EOPNOTSUPP;
	}
	wo = (rbuf == NULL || rlen == 0);
	mutex_lock(&d->data_mutex);
	st->data[0] = cmd;
	memcpy(&st->data[1], wbuf, wlen);
	if (wo)
		ret = dvb_usb_generic_write(d, st->data, 1 + wlen);
	else
		ret = dvb_usb_generic_rw(d, st->data, 1 + wlen,
					 rbuf, rlen, 0);
	mutex_unlock(&d->data_mutex);
	return ret;
}
```
```c
// [CVE-2017-8063 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static int cxusb_ctrl_msg(struct dvb_usb_device *d,
			  u8 cmd, u8 *wbuf, int wlen, u8 *rbuf, int rlen)
{
	struct cxusb_state *st = d->priv;
	int ret;
	if (1 + wlen > MAX_XFER_SIZE) {
		warn("i2c wr: len=%d is too big!\n", wlen);
		return -EOPNOTSUPP;
	}
	if (rlen > MAX_XFER_SIZE) {
		warn("i2c rd: len=%d is too big!\n", rlen);
		return -EOPNOTSUPP;
	}
	mutex_lock(&d->data_mutex);
	st->data[0] = cmd;
	memcpy(&st->data[1], wbuf, wlen);
	ret = dvb_usb_generic_rw(d, st->data, 1 + wlen, st->data, rlen, 0);
	if (!ret && rbuf && rlen)
		memcpy(rbuf,
```

---

### [CVE-2015-1333 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2015-1333 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
__releases(&keyring_serialise_link_sem)
{
	BUG_ON(index_key->type == NULL);
	kenter("%d,%s,", keyring->serial, index_key->type->name);
	if (index_key->type == &key_type_keyring)
		up_write(&keyring_serialise_link_sem);
	if (edit && !edit->dead_leaf) {
		key_payload_reserve(keyring,
				    keyring->datalen - KEYQUOTA_LINK_BYTES);
		assoc_array_cancel_edit(edit);
	}
	up_write(&keyring->sem);
}
```
```c
// [CVE-2015-1333 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
__releases(&keyring_serialise_link_sem)
{
	BUG_ON(index_key->type == NULL);
	kenter("%d,%s,", keyring->serial, index_key->type->name);
	if (index_key->type == &key_type_keyring)
		up_write(&keyring_serialise_link_sem);
	if (edit) {
		if (!edit->dead_leaf) {
			key_payload_reserve(keyring,
				keyring->datalen - KEYQUOTA_LINK_BYTES);
		}
		assoc_array_cancel_edit(edit);
	}
	up_write(&keyring->sem);
}
```

---

### [MITRE-0117 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0117 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int returnChunkSize(void *) {
                           ...
                     }int main() {...memcpy(destBuf, srcBuf, (returnChunkSize(destBuf)-1));...}
```

---

### [CVE-2017-8065 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2017-8065 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static int crypto_ccm_auth(struct aead_request *req, struct scatterlist *plain,
			   unsigned int cryptlen)
{
	struct crypto_ccm_req_priv_ctx *pctx = crypto_ccm_reqctx(req);
	struct crypto_aead *aead = crypto_aead_reqtfm(req);
	struct crypto_ccm_ctx *ctx = crypto_aead_ctx(aead);
	AHASH_REQUEST_ON_STACK(ahreq, ctx->mac);
	unsigned int assoclen = req->assoclen;
	struct scatterlist sg[3];
	u8 odata[16];
	u8 idata[16];
	int ilen, err;
	err = format_input(odata, req, cryptlen);
	if (err)
		goto out;
	sg_init_table(sg, 3);
	sg_set_buf(&sg[0], odata, 16);
	if (assoclen) {
		ilen = format_adata(idata, assoclen);
		sg_set_buf(&sg[1], idata, ilen);
		sg_chain(sg, 3, req->src);
	} else {
		ilen = 0;
		sg_chain(sg, 2, req->src);
	}
	ahash_request_set_tfm(ahreq, ctx->mac);
	ahash_request_set_callback(ahreq, pctx->flags, NULL, NULL);
	ahash_request_set_crypt(ahreq, sg, NULL, assoclen + ilen + 16);
	err = crypto_ahash_init(ahreq);
	if (err)
		goto ou
```
```c
// [CVE-2017-8065 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static int crypto_ccm_auth(struct aead_request *req, struct scatterlist *plain,
			   unsigned int cryptlen)
{
	struct crypto_ccm_req_priv_ctx *pctx = crypto_ccm_reqctx(req);
	struct crypto_aead *aead = crypto_aead_reqtfm(req);
	struct crypto_ccm_ctx *ctx = crypto_aead_ctx(aead);
	AHASH_REQUEST_ON_STACK(ahreq, ctx->mac);
	unsigned int assoclen = req->assoclen;
	struct scatterlist sg[3];
	u8 *odata = pctx->odata;
	u8 *idata = pctx->idata;
	int ilen, err;
	err = format_input(odata, req, cryptlen);
	if (err)
		goto out;
	sg_init_table(sg, 3);
	sg_
```

---

### [CVE-2021-29537 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2021-29537 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
void Compute(OpKernelContext* context) override {
    const float in_min = context->input(2).flat<float>()(0);
    const float in_max = context->input(3).flat<float>()(0);
    ImageResizerState st(align_corners_, false);
    st.ValidateAndCreateOutput(context);
    if (!context->status().ok()) return;
    if (st.output->NumElements() == 0) return;
    typename TTypes<T, 4>::ConstTensor image_data(
        context->input(0).tensor<T, 4>());
    typename TTypes<T, 4>::Tensor output_data(st.output->tensor<T, 4>());
    ResizeBilinear<T>(image_data, st.height_scale, st.width_scale, in_min,
                      in_max, half_pixel_centers_, &output_data);
    Tensor* out_min = nullptr;
    OP_REQUIRES_OK(context, context->allocate_output(1, {}, &out_min));
    out_min->flat<float>()(0) = in_min;
    Tensor* out_max = nullptr;
    OP_REQUIRES_OK(context, context->allocate_output(2, {}, &out_max));
    out_max->flat<float>()(0) = in_max;
  }
```
```c++
// [CVE-2021-29537 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
void Compute(OpKernelContext* context) override {
    const auto& in_min_tensor = context->input(2);
    OP_REQUIRES(context, TensorShapeUtils::IsScalar(in_min_tensor.shape()),
                errors::InvalidArgument("min must be a scalar"));
    const float in_min = in_min_tensor.flat<float>()(0);
    const auto& in_max_tensor = context->input(3);
    OP_REQUIRES(context, TensorShapeUtils::IsScalar(in_max_tensor.shape()),
                errors::InvalidArgument("max must be a scalar"));
    const float in_max = in_max_tensor.flat<float>()(0);

```

---

### [CVE-2015-2698 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2015-2698 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
iakerb_gss_export_sec_context(OM_uint32 *minor_status,
                              gss_ctx_id_t *context_handle,
                              gss_buffer_t interprocess_token)
{
    OM_uint32 maj;
    iakerb_ctx_id_t ctx = (iakerb_ctx_id_t)context_handle;
    if (!ctx->established)
        return GSS_S_UNAVAILABLE;
    maj = krb5_gss_export_sec_context(minor_status, &ctx->gssc,
                                      interprocess_token);
    if (ctx->gssc == GSS_C_NO_CONTEXT) {
        iakerb_release_context(ctx);
        *context_handle = GSS_C_NO_CONTEXT;
    }
    return maj;
}
```
```c
// [CVE-2015-2698 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
iakerb_gss_export_sec_context(OM_uint32 *minor_status,
                              gss_ctx_id_t *context_handle,
                              gss_buffer_t interprocess_token)
{
    OM_uint32 maj;
    iakerb_ctx_id_t ctx = (iakerb_ctx_id_t)*context_handle;
    if (!ctx->established)
        return GSS_S_UNAVAILABLE;
    maj = krb5_gss_export_sec_context(minor_status, &ctx->gssc,
                                      interprocess_token);
    if (ctx->gssc == GSS_C_NO_CONTEXT) {
        iakerb_release_context(ctx);
        *context_handle = GSS
```

---

### [CVE-2020-8904 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2020-8904 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int ecall_restore(const char *input, uint64_t input_len, char **output,
                  uint64_t *output_len) {
  if (!asylo::primitives::TrustedPrimitives::IsOutsideEnclave(input,
                                                              input_len)) {
    asylo::primitives::TrustedPrimitives::BestEffortAbort(
        "ecall_restore: input found to not be in untrusted memory.");
  }
  int result = 0;
  size_t tmp_output_len;
  try {
    result = asylo::Restore(input, static_cast<size_t>(input_len), output,
                            &tmp_output_len);
  } catch (...) {
    LOG(FATAL) << "Uncaught exception in enclave";
  }
  if (output_len) {
    *output_len = static_cast<uint64_t>(tmp_output_len);
  }
  return result;
}
```
```c++
// [CVE-2020-8904 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
int ecall_restore(const char *input, uint64_t input_len, char **output,
                  uint64_t *output_len) {
  if (!asylo::primitives::TrustedPrimitives::IsOutsideEnclave(input,
                                                              input_len) ||
      !asylo::primitives::TrustedPrimitives::IsOutsideEnclave(
          output_len, sizeof(uint64_t))) {
    asylo::primitives::TrustedPrimitives::BestEffortAbort(
        "ecall_restore: input/output found to not be in untrusted memory.");
  }
  int result = 0;
  size_t tmp_output_len;
  
```

---

### [MITRE-0012 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [MITRE-0012 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int main() {
                     ...
                     char *result = strstr(destBuf, "Replace Me");
                     int idx = result - destBuf;
                     strcpy(&destBuf[idx], srcBuf);
                     ...}
```

---

### [CVE-2017-18193 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2017-18193 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
bool f2fs_init_extent_tree(struct inode *inode, struct f2fs_extent *i_ext)
{
	struct f2fs_sb_info *sbi = F2FS_I_SB(inode);
	struct extent_tree *et;
	struct extent_node *en;
	struct extent_info ei;
	if (!f2fs_may_extent_tree(inode)) {
		if (i_ext && i_ext->len) {
			i_ext->len = 0;
			return true;
		}
		return false;
	}
	et = __grab_extent_tree(inode);
	if (!i_ext || !i_ext->len)
		return false;
	get_extent_info(&ei, i_ext);
	write_lock(&et->lock);
	if (atomic_read(&et->node_cnt))
		goto out;
	en = __init_extent_tree(sbi, et, &ei);
	if (en) {
		spin_lock(&sbi->extent_lock);
		list_add_tail(&en->list, &sbi->extent_list);
		spin_unlock(&sbi->extent_lock);
	}
out:
	write_unlock(&et->lock);
	return false;
}
```
```c
// [CVE-2017-18193 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
bool f2fs_init_extent_tree(struct inode *inode, struct f2fs_extent *i_ext)
{
	bool ret =  __f2fs_init_extent_tree(inode, i_ext);
	if (!F2FS_I(inode)->extent_tree)
		set_inode_flag(inode, FI_NO_EXTENT);
	return ret;
}
```

---

### [CVE-2017-8061 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2017-8061 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
int usb_cypress_load_firmware(struct usb_device *udev, const struct firmware *fw, int type)
{
	struct hexline *hx;
	u8 reset;
	int ret,pos=0;
	hx = kmalloc(sizeof(*hx), GFP_KERNEL);
	if (!hx)
		return -ENOMEM;
	reset = 1;
	if ((ret = usb_cypress_writemem(udev,cypress[type].cpu_cs_register,&reset,1)) != 1)
		err("could not stop the USB controller CPU.");
	while ((ret = dvb_usb_get_hexline(fw, hx, &pos)) > 0) {
		deb_fw("writing to address 0x%04x (buffer: 0x%02x %02x)\n", hx->addr, hx->len, hx->chk);
		ret = usb_cypress_writemem(udev, hx->addr, hx->data, hx->len);
		if (ret != hx->len) {
			err("error while transferring firmware (transferred size: %d, block size: %d)",
				ret, hx->len);
			ret = -EINVAL;
			break;
		}
	}
	if (ret < 0) {
		err("firmware download failed at %d with %d",pos,ret);
		kfree(hx);
		return ret;
	}
	if (ret == 0) {
		reset = 0;
		if (ret || usb_cypress_writemem(udev,cypress[type].cpu_cs_register,&reset,1) != 1) {

```
```c
// [CVE-2017-8061 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
int usb_cypress_load_firmware(struct usb_device *udev, const struct firmware *fw, int type)
{
	struct hexline *hx;
	u8 *buf;
	int ret, pos = 0;
	u16 cpu_cs_register = cypress[type].cpu_cs_register;
	buf = kmalloc(sizeof(*hx), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	hx = (struct hexline *)buf;
	buf[0] = 1;
	if (usb_cypress_writemem(udev, cpu_cs_register, buf, 1) != 1)
		err("could not stop the USB controller CPU.");
	while ((ret = dvb_usb_get_hexline(fw, hx, &pos)) > 0) {
		deb_fw("writing to address 0x%04x (buffer: 0x%02x %02x)\n", hx->addr,
```

---

### [CVE-2011-4604 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2011-4604 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
static ssize_t bat_socket_read(struct file *file, char __user *buf,
			       size_t count, loff_t *ppos)
{
	struct socket_client *socket_client = file->private_data;
	struct socket_packet *socket_packet;
	size_t packet_len;
	int error;
	if ((file->f_flags & O_NONBLOCK) && (socket_client->queue_len == 0))
		return -EAGAIN;
	if ((!buf) || (count < sizeof(struct icmp_packet)))
		return -EINVAL;
	if (!access_ok(VERIFY_WRITE, buf, count))
		return -EFAULT;
	error = wait_event_interruptible(socket_client->queue_wait,
					 socket_client->queue_len);
	if (error)
		return error;
	spin_lock_bh(&socket_client->lock);
	socket_packet = list_first_entry(&socket_client->queue_list,
					 struct socket_packet, list);
	list_del(&socket_packet->list);
	socket_client->queue_len--;
	spin_unlock_bh(&socket_client->lock);
	error = copy_to_user(buf, &socket_packet->icmp_packet,
			     socket_packet->icmp_len);
	packet_len = socket_packet->icmp_len;
	kfree(
```
```c
// [CVE-2011-4604 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
static ssize_t bat_socket_read(struct file *file, char __user *buf,
			       size_t count, loff_t *ppos)
{
	struct socket_client *socket_client = file->private_data;
	struct socket_packet *socket_packet;
	size_t packet_len;
	int error;
	if ((file->f_flags & O_NONBLOCK) && (socket_client->queue_len == 0))
		return -EAGAIN;
	if ((!buf) || (count < sizeof(struct icmp_packet)))
		return -EINVAL;
	if (!access_ok(VERIFY_WRITE, buf, count))
		return -EFAULT;
	error = wait_event_interruptible(socket_client->queue_wait,
					 socket_client->queue_len);
```

---

### [CVE-2020-1899 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [CVE-2020-1899 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
bool VariableUnserializer::matchString(folly::StringPiece str) {
  const char* p = m_buf;
  assertx(p <= m_end);
  int total = 0;
  if (*p == 'S') {
    total = 2 + 8 + 1;
    if (p + total > m_end) return false;
    p++;
    if (*p++ != ':') return false;
    auto const sd = *reinterpret_cast<StringData*const*>(p);
    assertx(sd->isStatic());
    if (str.compare(sd->slice()) != 0) return false;
    p += size_t(8);
  } else {
    const auto ss = str.size();
    if (ss >= 100) return false;
    int digits = ss >= 10 ? 2 : 1;
    total = 2 + digits + 2 + ss + 2;
    if (p + total > m_end) return false;
    if (*p++ != 's') return false;
    if (*p++ != ':') return false;
    if (digits == 2) {
      if (*p++ != '0' + ss/10) return false;
      if (*p++ != '0' + ss%10) return false;
    } else {
      if (*p++ != '0' + ss) return false;
    }
    if (*p++ != ':') return false;
    if (*p++ != '\"') return false;
    if (memcmp(p, str.data
```
```c++
// [CVE-2020-1899 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
bool VariableUnserializer::matchString(folly::StringPiece str) {
  const char* p = m_buf;
  assertx(p <= m_end);
  int total = 0;
  if (*p == 'S' && type() == VariableUnserializer::Type::APCSerialize) {
    total = 2 + 8 + 1;
    if (p + total > m_end) return false;
    p++;
    if (*p++ != ':') return false;
    auto const sd = *reinterpret_cast<StringData*const*>(p);
    assertx(sd->isStatic());
    if (str.compare(sd->slice()) != 0) return false;
    p += size_t(8);
  } else {
    const auto ss = str.size();
    if (ss >= 100) return false;

```

---

### [CVE-2016-10154 | Language: C | CWE-787 (Out-of-bounds Write)]
```c
// [CVE-2016-10154 | Language: C | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
smbhash(unsigned char *out, const unsigned char *in, unsigned char *key)
{
	int rc;
	unsigned char key2[8];
	struct crypto_skcipher *tfm_des;
	struct scatterlist sgin, sgout;
	struct skcipher_request *req;
	str_to_key(key, key2);
	tfm_des = crypto_alloc_skcipher("ecb(des)", 0, CRYPTO_ALG_ASYNC);
	if (IS_ERR(tfm_des)) {
		rc = PTR_ERR(tfm_des);
		cifs_dbg(VFS, "could not allocate des crypto API\n");
		goto smbhash_err;
	}
	req = skcipher_request_alloc(tfm_des, GFP_KERNEL);
	if (!req) {
		rc = -ENOMEM;
		cifs_dbg(VFS, "could not allocate des crypto API\n");
		goto smbhash_free_skcipher;
	}
	crypto_skcipher_setkey(tfm_des, key2, 8);
	sg_init_one(&sgin, in, 8);
	sg_init_one(&sgout, out, 8);
	skcipher_request_set_callback(req, 0, NULL, NULL);
	skcipher_request_set_crypt(req, &sgin, &sgout, 8, NULL);
	rc = crypto_skcipher_encrypt(req);
	if (rc)
		cifs_dbg(VFS, "could not encrypt crypt key rc: %d\n", rc);
	skcipher_request_free(req);
smbhash_f
```
```c
// [CVE-2016-10154 | Language: C | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
smbhash(unsigned char *out, const unsigned char *in, unsigned char *key)
{
	unsigned char key2[8];
	struct crypto_cipher *tfm_des;
	str_to_key(key, key2);
	tfm_des = crypto_alloc_cipher("des", 0, 0);
	if (IS_ERR(tfm_des)) {
		cifs_dbg(VFS, "could not allocate des crypto API\n");
		return PTR_ERR(tfm_des);
	}
	crypto_cipher_setkey(tfm_des, key2, 8);
	crypto_cipher_encrypt_one(tfm_des, out, in);
	crypto_free_cipher(tfm_des);
	return 0;
}
```

---

### [DPO-0297 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0297 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void copyString(char* dest, char* src) {
    strcpy(dest, src);
}
int main() {
    char src[10];
    char dest[5];
    std::cout << "Enter a string: ";
    std::cin >> src;
    copyString(dest, src);
    std::cout << "Copied string: " << dest << std::endl;
    return 0;
}
```
```c++
// [DPO-0297 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <string.h>
void copyString(char* dest, const char* src, size_t destSize) {
    size_t len = strlen(src);
    if(len >= destSize)
        len = destSize - 1;
    memcpy(dest, src, len);
    dest[len] = '\0';
}
int main() {
    char src[10];
    char dest[5];
    std::cout << "Enter a string: ";
    std::cin >> src;
    copyString(dest, src, sizeof(dest));
    std::cout << "Copied string: " << dest << std::endl; suspected vulnerability
    return 0;
}
```

---

### [DPO-0264 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0264 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string>
void print_name(char* name) {
    char buffer[10];
    strcpy(buffer, name);
    std::cout << "Hello, " << buffer << "!\n";
}
int main() {
    char name[256];
    std::cin >> name;
    print_name(name);
    return 0;
}
```
```c++
// [DPO-0264 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <string>
#include <algorithm>
void print_name(const std::string& name) {
    std::cout << "Hello, " << name << "!\n";
}
int main() {
    std::string name;
    std::getline(std::cin, name);
    name.erase(name.begin(), std::find_if(name.begin(), name.end(), [](int ch) {
        return !std::isspace(ch);
    }));
    name.erase(std::find_if(name.rbegin(), name.rend(), [](int ch) {
        return !std::isspace(ch);
    }).base(), name.end());
    print_name(name);
    return 0;
}
```

---

### [DPO-0396 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0396 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <cstring>
#include <iostream>
void printBuffer(char* buffer, int size) {
    for(int i = 0; i < size; ++i) {
        std::cout << buffer[i]; inclusion of null character
    }
}
int main() {
    char buffer[10];
    char source[] = "This is a long string.";
    strcpy(buffer, source);
    printBuffer(buffer, 10);
    return 0;
}
```
```c++
// [DPO-0396 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <cstring>
#include <iostream>
void printBuffer(const char* buffer) {
    while(*buffer) {
        std::cout << *buffer++;
    }
}
int main() {
    char buffer[20];
    const char source[] = "This is a long string.";
    if(sizeof(source) <= sizeof(buffer)) {
        strcpy(buffer, source);
        printBuffer(buffer);
    } else {
        std::cerr << "Source string too large to fit into buffer\n";
    }
    return 0;
}
```

---

### [DPO-0165 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0165 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <string.h>
void authenticate(char* password) {
    char buffer[10];
    strcpy(buffer, password);
}
int main() {
    char largePassword[20] = "ThisIsAVeryLargePassword";
    authenticate(largePassword);
    return 0;
}
```
```c++
// [DPO-0165 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <cstring>
#include <iostream>
void authenticate(const char* password) {
    constexpr size_t bufferSize = 10;
    char buffer[bufferSize];
    buffer[bufferSize - 1] = '\0';
    std::strncpy(buffer, password, bufferSize - 1);
    buffer[bufferSize - 1] = '\0';
    std::cout << "Buffer content: " << buffer << std::endl;
}
int main() {
    constexpr size_t largePasswordSize = 20;
    char largePassword[largePasswordSize] = "ThisIsAVeryLargePassword";
    largePassword[largePasswordSize - 1] = '\0';
    authenticate(largePassword);
    re
```

---

### [DPO-0473 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0473 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void function1(char* buffer) {
    char array[5];
    strcpy(array, buffer);
}
int main() {
    char large_buffer[10] = "This is a large buffer";
    function1(large_buffer);
    return 0;
}
```
```c++
// [DPO-0473 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void function1(const char* buffer) {
    const size_t bufferSize = 5;
    char array[bufferSize];
    std::strncpy(array, buffer, bufferSize - 1);
    array[bufferSize - 1] = '\0';
}
int main() {
    const size_t largeBufferSize = 10;
    char large_buffer[largeBufferSize] = "This is a large buffer";
    function1(large_buffer);
    return 0;
}
```

---

### [DPO-0308 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0308 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <string.h>
#include <stdio.h>
void foo(char* src) {
    char dest[10];
    strcpy(dest, src);
}
int main() {
    char large_string[20] = "This is a large string";
    foo(large_string);
    return 0;
}
```
```c++
// [DPO-0308 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <string.h>
#include <stdio.h>
void foo(const char* src) {
    char dest[10];
    strncpy(dest, src, sizeof(dest));
    dest[sizeof(dest) - 1] = '\0';
}
int main() {
    char large_string[20] = "This is a large string";
    foo(large_string);
    return 0;
}
```

---

### [DPO-0099 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0099 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <cstring>
#include <iostream>
void copyString(char* dest, const char* src) {
    std::strcpy(dest, src);
}
int main() {
    char buffer[10];
    const char* source = "This string is way too long for the buffer!";
    copyString(buffer, source);
    std::cout << "Buffer: " << buffer << std::endl;
    return 0;
}
```
```c++
// [DPO-0099 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <cstring>
#include <iostream>
void copyString(char* dest, const char* src, size_t destSize) {
    if (destSize > 0) {
        strncpy(dest, src, destSize - 1);
        dest[destSize - 1] = '\0';
    }
}
int main() {
    char buffer[10];
    const char* source = "This string is way too long for the buffer!";
    copyString(buffer, source, sizeof(buffer));
    std::cout << "Buffer: " << buffer << std::endl;
    return 0;
}
```

---

### [DPO-0055 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0055 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void app_handler(char* input) {
    char buffer[10];
    strcpy(buffer, input);
}
int main() {
    char large_input[20] = "This is a large input";
    app_handler(large_input);
    return 0;
}
```
```c++
// [DPO-0055 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void app_handler(const char* input) {
    const size_t bufferSize = 10;
    char buffer[bufferSize];
    strncpy(buffer, input, bufferSize - 1);
    buffer[bufferSize - 1] = '\0';
}
int main() {
    const size_t largeInputSize = 20;
    char large_input[largeInputSize] = "This is a large input";
    large_input[largeInputSize - 1] = '\0';
    app_handler(large_input);
    return 0;
}
```

---

### [DPO-0044 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0044 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void copyString(char* dest, const char* src) {
    strcpy(dest, src);
}
int main() {
    char buffer[10];
    const char* source = "This is a long string that will cause a buffer overflow!";
    copyString(buffer, source);
    std::cout << "Copied string: " << buffer << std::endl;
    return 0;
}
```
```c++
// [DPO-0044 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void copyString(char* dest, const char* src, size_t destSize) {
    strncpy(dest, src, destSize - 1);
    dest[destSize - 1] = '\0';
}
int main() {
    constexpr size_t bufferSize = 10;
    char buffer[bufferSize];
    const char* source = "This is a long string that will cause a buffer overflow!";
    copyString(buffer, source, bufferSize);
    std::cout << "Copied string: " << buffer << std::endl; constrained to the buffer size
    return 0;
}
```

---

### [DPO-0077 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0077 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void copy_data(char* input) {
    char buffer[10];
    strcpy(buffer, input);
    std::cout << "Data copied: " << buffer << std::endl;
}
int main() {
    char large_input[] = "This is a long string that will cause a buffer overflow!";
    copy_data(large_input);
    return 0;
}
```
```c++
// [DPO-0077 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void copy_data(const char* input) {
    const size_t bufferSize = 10;
    char buffer[bufferSize + 1];
    strncpy(buffer, input, bufferSize);
    buffer[bufferSize] = '\0';
    std::cout << "Data copied: " << buffer << std::endl;
}
int main() {
    const char large_input[] = "This is a long string that will cause a buffer overflow!";
    copy_data(large_input);
    return 0;
}
```

---

### [DPO-0506 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0506 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void func(char* str) {
    char buffer[10];
    strcpy(buffer, str);
    std::cout << "Input string: " << buffer << std::endl;
}
int main() {
    char large_str[20] = "This is a larger string";
    func(large_str);
    return 0;
}
```
```c++
// [DPO-0506 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void func(const char* str) {
    const size_t bufferSize = 10;
    char buffer[bufferSize + 1];
    strncpy(buffer, str, bufferSize);
    buffer[bufferSize] = '\0';
    std::cout << "Input string: " << buffer << std::endl; Hawk: I have fixed the buffer overflow vulnerability by limiting the copy operation to the buffer size.
}
int main() {
    const size_t largeStrSize = 20;
    char large_str[largeStrSize] = "This is a larger string";
    func(large_str);
    return 0;
}
```

---

### [DPO-0484 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0484 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
using namespace std;
int main() {
    char buffer[10];
    int i;
    for(i=0; i<=15; i++){
        buffer[i] = 'A';
    }
    buffer[i] = '\0';
    cout << "Buffer contents: " << buffer << endl;
    return 0;
}
```
```c++
// [DPO-0484 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
using namespace std;
int main() {
    const int BUFFER_SIZE = 10;
    char buffer[BUFFER_SIZE + 1];
    int i;
    for(i=0; i<BUFFER_SIZE; i++){
        buffer[i] = 'A';
    }
    buffer[i] = '\0';
    cout << "Buffer contents: " << buffer << endl; ready to be used
    return 0;
}
```

---

### [DPO-0330 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0330 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
class User {
public:
    char username[10];
    char password[10];
};
void login(User* user) {
    std::cout << "Enter your username: ";
    std::cin >> user->username;
    std::cout << "Enter your password: ";
    std::cin >> user->password;
}
int main() {
    User* user = new User();
    login(user);
    std::cout << "Hello, " << user->username << "!" << std::endl;
    delete user;
    return 0;
}
```
```c++
// [DPO-0330 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <string>
class User {
private:
    std::string username;
    std::string password;
public:
    void login() {
        std::cout << "Enter your username: ";
        std::getline(std::cin, username);
        std::cout << "Enter your password: ";
        std::getline(std::cin, password);
    }
    const std::string& getUsername() const {
        return username;
    }
};
int main() {
    User* user = new User();
    user->login();
    std::cout << "Hello, " << user->getUsername() << "!" << std::endl;
    delete user;
 
```

---

### [DPO-0187 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0187 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <cstring>
void copyInput(char* buffer, int size) {
    std::cin >> buffer;
}
int main() {
    char buffer[10];
    copyInput(buffer, sizeof(buffer));
    std::cout << buffer << std::endl;
    return 0;
}
```
```c++
// [DPO-0187 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void copyInput(char* buffer, int size) {
    std::cin.getline(buffer, size);
}
int main() {
    const int bufferSize = 10;
    char buffer[bufferSize];
    copyInput(buffer, bufferSize);
    std::cout << buffer << std::endl; far
    return 0;
}
```

---

### [DPO-0352 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0352 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void app_handler(char* input) {
    char buffer[10];
    strcpy(buffer, input);
    std::cout << "Input copied into buffer: " << buffer << std::endl;
}
int main() {
    char largeInput[20] = "This is a large input";
    app_handler(largeInput);
    return 0;
}
```
```c++
// [DPO-0352 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
void app_handler(const char* input) {
    constexpr size_t bufferSize = 10;
    char buffer[bufferSize + 1];
    strncpy(buffer, input, bufferSize);
    buffer[bufferSize] = '\0';
    std::cout << "Input copied into buffer: " << buffer << std::endl; Hawk: Please note that strncpy does not guarantee null-termination if the source string is larger than the specified length.
}
int main() {
    constexpr size_t largeInputSize = 20;
    char largeInput[largeInputSize] = "This is a large input";
    app_handler(
```

---

### [DPO-0132 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0132 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <cstring>
void copyString(char* dest, const char* src) {
    strcpy(dest, src);
}
int main() {
    char largeBuffer[10];
    char smallBuffer[5];
    copyString(largeBuffer, "Hello, World!");
    return 0;
}
```
```c++
// [DPO-0132 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <cstring>
#include <iostream>
void copyString(char* dest, const char* src, size_t destSize) {
    if(strlen(src) < destSize){
        strcpy(dest, src);
    } else {
        std::cerr << "Error: Buffer Overflow." << std::endl;
    }
}
int main() {
    char largeBuffer[20];
    char smallBuffer[5];
    copyString(largeBuffer, "Hello, World", sizeof(largeBuffer));
    return 0;
}
```

---

### [DPO-0198 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0198 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <string.h>
void copy_data(char* dest, char* src, int size) {
    memcpy(dest, src, size);
}
int main() {
    char src[10] = "Hello, World!";
    char dest[5];
    copy_data(dest, src, sizeof(src));
    return 0;
}
```
```c++
// [DPO-0198 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <string.h>
void copy_data(char* dest, const char* src, size_t destSize) {
    size_t srcLen = strlen(src);
    if (srcLen + 1 <= destSize) {
        memcpy(dest, src, srcLen + 1);
    } else {
        memcpy(dest, src, destSize - 1);
        dest[destSize - 1] = '\0';
    }
}
int main() {
    char src[10] = "Hello, World!";
    char dest[5];
    copy_data(dest, src, sizeof(dest));
    return 0;
}
```

---

### [DPO-0088 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0088 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
void copy_input(char* buf) {
    std::cin >> buf;
}
int main() {
    char buf[10];
    copy_input(buf);
    return 0;
}
```
```c++
// [DPO-0088 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <string.h>
void copy_input(char* buf, int size) {
    std::cin.width(size);
    std::cin >> buf;
}
int main() {
    const int size = 10;
    char buf[size];
    copy_input(buf, size - 1);
    return 0;
}
```

---

### [DPO-0407 | Language: C++ | CWE-787 (Out-of-bounds Write)]
```c++
// [DPO-0407 | Language: C++ | CWE-787 (Out-of-bounds Write)] - VULNERABLE PATTERN
#include <iostream>
#include <string.h>
int main() {
    char buffer[10];
    char input[20] = "This is a long string";
    strcpy(buffer, input);
    std::cout << "Buffer content: " << buffer << std::endl;
    return 0;
}
```
```c++
// [DPO-0407 | Language: C++ | CWE-787 (Out-of-bounds Write)] - PATCHED SAFE PATTERN
#include <iostream>
#include <cstring>
int main() {
    const int bufferSize = 10;
    char buffer[bufferSize];
    const int inputSize = 20;
    char input[inputSize] = "This is a long string";
    strncpy(buffer, input, bufferSize - 1);
    buffer[bufferSize - 1] = '\0';
    std::cout << "Buffer content: " << buffer << std::endl; Hawk: I'm sorry but the string "This is a long string" is larger than the buffer size you have specified. It will cause a buffer overflow. You should either increase the buffer size or ensure that the input string is
```

---

