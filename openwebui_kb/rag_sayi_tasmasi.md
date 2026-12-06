# Security Vulnerability & Patch Reference: sayi_tasmasi

### [CVE-2018-18206 | Language: Go | CWE-190 (Integer Overflow or Wraparound)]
```go
// [CVE-2018-18206 | Language: Go | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
func (net *Network) checkTopicRegister(data *topicRegister) (*pong, error) {
	var pongpkt ingressPacket
	if err := decodePacket(data.Pong, &pongpkt); err != nil {
		return nil, err
	}
	if pongpkt.ev != pongPacket {
		return nil, errors.New("is not pong packet")
	}
	if pongpkt.remoteID != net.tab.self.ID {
		return nil, errors.New("not signed by us")
	}
	hash, _, _ := wireHash(data.Topics)
	if hash != pongpkt.data.(*pong).TopicHash {
		return nil, errors.New("topic hash mismatch")
	}
	if data.Idx < 0 || int(data.Idx) >= len(data.Topics) {
		return nil, errors.New("topic index out of range")
	}
	return pongpkt.data.(*pong), nil
}
```
```go
// [CVE-2018-18206 | Language: Go | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
func (net *Network) checkTopicRegister(data *topicRegister) (*pong, error) {
	var pongpkt ingressPacket
	if err := decodePacket(data.Pong, &pongpkt); err != nil {
		return nil, err
	}
	if pongpkt.ev != pongPacket {
		return nil, errors.New("is not pong packet")
	}
	if pongpkt.remoteID != net.tab.self.ID {
		return nil, errors.New("not signed by us")
	}
	hash, _, _ := wireHash(data.Topics)
	if hash != pongpkt.data.(*pong).TopicHash {
		return nil, errors.New("topic hash mismatch")
	}
	if int(data.Idx) < 0 || int(data.Idx) >= len(data.Topics) {
	
```

---

### [CVE-2020-28371 | Language: Java | CWE-190 (Integer Overflow or Wraparound)]
```java
// [CVE-2020-28371 | Language: Java | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
public void write(byte[] b, int offset, int length) throws IOException {
    if (b == null) {
      throw new NullPointerException();
    }
    if (offset < 0 || offset + length > b.length) {
      throw new ArrayIndexOutOfBoundsException();
    }
    write(fd, b, offset, length);
  }
```
```java
// [CVE-2020-28371 | Language: Java | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
public void write(byte[] b, int offset, int length) throws IOException {
    if (b == null) {
      throw new NullPointerException();
    }
    if (offset < 0 || length < 0 || length > b.length || offset > b.length - length) {
      throw new ArrayIndexOutOfBoundsException();
    }
    write(fd, b, offset, length);
  }
```

---

### [DPO-0741 | Language: C# | CWE-190 (Integer Overflow or Wraparound)]
```c#
// [DPO-0741 | Language: C# | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
public class app_handler
{
    public void app_handler(string userInput)
    {
        long num = Convert.ToInt64(userInput);
        Console.WriteLine(num);
    }
}
```
```c#
// [DPO-0741 | Language: C# | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
using System;
public class SecureOptimizedClass
{
    public void SafeCast(string userInput)
    {
        long num;
        bool success = Int64.TryParse(userInput, out num);
        if (success)
        {
            Console.WriteLine(num);
        }
        else
        {
            Console.WriteLine("Invalid format or overflow error. Please enter a valid 64-bit integer.");
        }
    }
}
```

---

### [DPO-3103 | Language: Go | CWE-190 (Integer Overflow or Wraparound)]
```go
// [DPO-3103 | Language: Go | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
package main
import "fmt"
func main() {
    var x uint8 = 255
    fmt.Println(x)
    x = x + 10
    fmt.Println(x)
}
```
```go
// [DPO-3103 | Language: Go | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"math"
)
func main() {
	var x uint8 = 255
	fmt.Println(x)
	sum := uint64(x) + 10
	if sum > math.MaxUint8 {
		fmt.Println("Overflow occurred")
	} else {
		fmt.Println(uint8(sum))
	}
}
```

---

### [DPO-3891 | Language: C# | CWE-190 (Integer Overflow or Wraparound)]
```c#
// [DPO-3891 | Language: C# | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
public class Program
{
    public static void Main()
    {
        int x = int.MaxValue;
        unchecked
        {
            int y = x + 1;
            Console.WriteLine(y);
        }
    }
}
```
```c#
// [DPO-3891 | Language: C# | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        int x = int.MaxValue;
        try
        {
            checked
            {
                int y = x + 1;
                Console.WriteLine(y);
            }
        }
        catch (OverflowException)
        {
            Console.WriteLine("Arithmetic operation resulted in an overflow.");
        }
    }
}
```

---

### [DPO-0697 | Language: C# | CWE-190 (Integer Overflow or Wraparound)]
```c#
// [DPO-0697 | Language: C# | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
public class app_handler
{
    public void Execute()
    {
        checked
        {
            int x = int.MaxValue;
            int y = 10;
            int z = x + y;
        }
    }
}
```
```c#
// [DPO-0697 | Language: C# | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
public class SecureOptimizedClass
{
    public void Execute()
    {
        try
        {
            checked
            {
                int x = int.MaxValue;
                int y = 10;
                int z = x + y;
            }
        }
        catch (OverflowException ex)
        {
            Console.WriteLine("An overflow occurred!");
        }
    }
}
```

---

### [CVE-2016-8636 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [CVE-2016-8636 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
int mem_check_range(struct rxe_mem *mem, u64 iova, size_t length)
{
	switch (mem->type) {
	case RXE_MEM_TYPE_DMA:
		return 0;
	case RXE_MEM_TYPE_MR:
	case RXE_MEM_TYPE_FMR:
		return ((iova < mem->iova) ||
			((iova + length) > (mem->iova + mem->length))) ?
			-EFAULT : 0;
	default:
		return -EFAULT;
	}
}
```
```c
// [CVE-2016-8636 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
int mem_check_range(struct rxe_mem *mem, u64 iova, size_t length)
{
	switch (mem->type) {
	case RXE_MEM_TYPE_DMA:
		return 0;
	case RXE_MEM_TYPE_MR:
	case RXE_MEM_TYPE_FMR:
		if (iova < mem->iova ||
		    length > mem->length ||
		    iova > mem->iova + mem->length - length)
			return -EFAULT;
		return 0;
	default:
		return -EFAULT;
	}
}
```

---

### [CVE-2016-2347 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [CVE-2016-2347 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
static int decode_level3_header(LHAFileHeader **header, LHAInputStream *stream)
{
	unsigned int header_len;
	if (lha_decode_uint16(&RAW_DATA(header, 0)) != 4) {
		return 0;
	}
	if (!extend_raw_data(header, stream,
	                     LEVEL_3_HEADER_LEN - RAW_DATA_LEN(header))) {
		return 0;
	}
	header_len = lha_decode_uint32(&RAW_DATA(header, 24));
	if (header_len > LEVEL_3_MAX_HEADER_LEN) {
		return 0;
	}
	if (!extend_raw_data(header, stream,
	                     header_len - RAW_DATA_LEN(header))) {
		return 0;
	}
	memcpy((*header)->compress_method, &RAW_DATA(header, 2), 5);
	(*header)->compress_method[5] = '\0';
	(*header)->compressed_length = lha_decode_uint32(&RAW_DATA(header, 7));
	(*header)->length = lha_decode_uint32(&RAW_DATA(header, 11));
	(*header)->timestamp = lha_decode_uint32(&RAW_DATA(header, 15));
	(*header)->crc = lha_decode_uint16(&RAW_DATA(header, 21));
	(*header)->os_type = RAW_DATA(header, 23);
	if (!decode_exten
```
```c++
// [CVE-2016-2347 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
static int decode_level3_header(LHAFileHeader **header, LHAInputStream *stream)
{
	unsigned int header_len;
	if (lha_decode_uint16(&RAW_DATA(header, 0)) != 4) {
		return 0;
	}
	if (!extend_raw_data(header, stream,
	                     LEVEL_3_HEADER_LEN - RAW_DATA_LEN(header))) {
		return 0;
	}
	header_len = lha_decode_uint32(&RAW_DATA(header, 24));
	if (header_len > LEVEL_3_MAX_HEADER_LEN
	 || header_len < RAW_DATA_LEN(header)) {
		return 0;
	}
	if (!extend_raw_data(header, stream,
	                     header_len - RAW_DATA_LEN(header))) {
	
```

---

### [MITRE-0023 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0023 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
char firstname[20];char lastname[20];char fullname[40];fullname[0] = '\0';strncat(fullname, firstname, 20);strncat(fullname, lastname, 20);
```
```c
// [MITRE-0023 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
char firstname[20];char lastname[20];char fullname[40];fullname[0] = '\0';strncat(fullname, firstname, sizeof(fullname)-strlen(fullname)-1);strncat(fullname, lastname, sizeof(fullname)-strlen(fullname)-1);
```

---

### [CVE-2016-6872 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [CVE-2016-6872 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
String StringUtil::Implode(const Variant& items, const String& delim,
                           const bool checkIsContainer  ) {
  if (checkIsContainer && !isContainer(items)) {
    throw_param_is_not_container();
  }
  int size = getContainerSize(items);
  if (size == 0) return empty_string();
  req::vector<String> sitems;
  sitems.reserve(size);
  int len = 0;
  int lenDelim = delim.size();
  for (ArrayIter iter(items); iter; ++iter) {
    sitems.emplace_back(iter.second().toString());
    len += sitems.back().size() + lenDelim;
  }
  len -= lenDelim;
  assert(sitems.size() == size);
  String s = String(len, ReserveString);
  char *buffer = s.mutableData();
  const char *sdelim = delim.data();
  char *p = buffer;
  String &init_str = sitems[0];
  int init_len = init_str.size();
  memcpy(p, init_str.data(), init_len);
  p += init_len;
  for (int i = 1; i < size; i++) {
    String &item = sitems[i];
    memcpy(p, sdelim, lenDelim);
   
```
```c++
// [CVE-2016-6872 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
String StringUtil::Implode(const Variant& items, const String& delim,
                           const bool checkIsContainer  ) {
  if (checkIsContainer && !isContainer(items)) {
    throw_param_is_not_container();
  }
  int size = getContainerSize(items);
  if (size == 0) return empty_string();
  req::vector<String> sitems;
  sitems.reserve(size);
  size_t len = 0;
  size_t lenDelim = delim.size();
  for (ArrayIter iter(items); iter; ++iter) {
    sitems.emplace_back(iter.second().toString());
    len += sitems.back().size() + lenDelim;
  }
  
```

---

### [CVE-2018-13406 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [CVE-2018-13406 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
static int uvesafb_setcmap(struct fb_cmap *cmap, struct fb_info *info)
{
	struct uvesafb_pal_entry *entries;
	int shift = 16 - dac_width;
	int i, err = 0;
	if (info->var.bits_per_pixel == 8) {
		if (cmap->start + cmap->len > info->cmap.start +
		    info->cmap.len || cmap->start < info->cmap.start)
			return -EINVAL;
		entries = kmalloc(sizeof(*entries) * cmap->len, GFP_KERNEL);
		if (!entries)
			return -ENOMEM;
		for (i = 0; i < cmap->len; i++) {
			entries[i].red   = cmap->red[i]   >> shift;
			entries[i].green = cmap->green[i] >> shift;
			entries[i].blue  = cmap->blue[i]  >> shift;
			entries[i].pad   = 0;
		}
		err = uvesafb_setpalette(entries, cmap->len, cmap->start, info);
		kfree(entries);
	} else {
		for (i = 0; i < cmap->len; i++) {
			err |= uvesafb_setcolreg(cmap->start + i, cmap->red[i],
						cmap->green[i], cmap->blue[i],
						0, info);
		}
	}
	return err;
}
```
```c
// [CVE-2018-13406 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
static int uvesafb_setcmap(struct fb_cmap *cmap, struct fb_info *info)
{
	struct uvesafb_pal_entry *entries;
	int shift = 16 - dac_width;
	int i, err = 0;
	if (info->var.bits_per_pixel == 8) {
		if (cmap->start + cmap->len > info->cmap.start +
		    info->cmap.len || cmap->start < info->cmap.start)
			return -EINVAL;
		entries = kmalloc_array(cmap->len, sizeof(*entries),
					GFP_KERNEL);
		if (!entries)
			return -ENOMEM;
		for (i = 0; i < cmap->len; i++) {
			entries[i].red   = cmap->red[i]   >> shift;
			entries[i].green = cmap->green[i] >> 
```

---

### [MITRE-0019 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0019 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
#define JAN 1#define FEB 2#define MAR 3
                     short getMonthlySales(int month) {...}
                     float calculateRevenueForQuarter(short quarterSold) {...}
                     int determineFirstQuarterRevenue() {
                           float quarterRevenue = 0.0f;
                           short JanSold = getMonthlySales(JAN);  short FebSold = getMonthlySales(FEB);  short MarSold = getMonthlySales(MAR);
                           short quarterSold = JanSold + FebSold + MarSold;
                           quarterRevenue = calculateRevenueForQuarter(quarterSold);
                           saveFirstQuarterRevenue(quarterRevenue);
                           return 0;
                     }
```
```c
// [MITRE-0019 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
...float calculateRevenueForQuarter(long quarterSold) {...}
                     int determineFirstQuarterRevenue() {
                        ...
                           long quarterSold = JanSold + FebSold + MarSold;
                           quarterRevenue = calculateRevenueForQuarter(quarterSold);
                           ...
                     }
```

---

### [CVE-2012-0038 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [CVE-2012-0038 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
xfs_acl_from_disk(struct xfs_acl *aclp)
{
	struct posix_acl_entry *acl_e;
	struct posix_acl *acl;
	struct xfs_acl_entry *ace;
	int count, i;
	count = be32_to_cpu(aclp->acl_cnt);
	if (count > XFS_ACL_MAX_ENTRIES)
		return ERR_PTR(-EFSCORRUPTED);
	acl = posix_acl_alloc(count, GFP_KERNEL);
	if (!acl)
		return ERR_PTR(-ENOMEM);
	for (i = 0; i < count; i++) {
		acl_e = &acl->a_entries[i];
		ace = &aclp->acl_entry[i];
		acl_e->e_tag = be32_to_cpu(ace->ae_tag);
		acl_e->e_perm = be16_to_cpu(ace->ae_perm);
		switch (acl_e->e_tag) {
		case ACL_USER:
		case ACL_GROUP:
			acl_e->e_id = be32_to_cpu(ace->ae_id);
			break;
		case ACL_USER_OBJ:
		case ACL_GROUP_OBJ:
		case ACL_MASK:
		case ACL_OTHER:
			acl_e->e_id = ACL_UNDEFINED_ID;
			break;
		default:
			goto fail;
		}
	}
	return acl;
fail:
	posix_acl_release(acl);
	return ERR_PTR(-EINVAL);
}
```
```c
// [CVE-2012-0038 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
xfs_acl_from_disk(struct xfs_acl *aclp)
{
	struct posix_acl_entry *acl_e;
	struct posix_acl *acl;
	struct xfs_acl_entry *ace;
	unsigned int count, i;
	count = be32_to_cpu(aclp->acl_cnt);
	if (count > XFS_ACL_MAX_ENTRIES)
		return ERR_PTR(-EFSCORRUPTED);
	acl = posix_acl_alloc(count, GFP_KERNEL);
	if (!acl)
		return ERR_PTR(-ENOMEM);
	for (i = 0; i < count; i++) {
		acl_e = &acl->a_entries[i];
		ace = &aclp->acl_entry[i];
		acl_e->e_tag = be32_to_cpu(ace->ae_tag);
		acl_e->e_perm = be16_to_cpu(ace->ae_perm);
		switch (acl_e->e_tag) {
		case ACL_
```

---

### [CVE-2017-18257 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [CVE-2017-18257 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
static int __get_data_block(struct inode *inode, sector_t iblock,
			struct buffer_head *bh, int create, int flag,
			pgoff_t *next_pgofs)
{
	struct f2fs_map_blocks map;
	int err;
	map.m_lblk = iblock;
	map.m_len = bh->b_size >> inode->i_blkbits;
	map.m_next_pgofs = next_pgofs;
	err = f2fs_map_blocks(inode, &map, create, flag);
	if (!err) {
		map_bh(bh, inode->i_sb, map.m_pblk);
		bh->b_state = (bh->b_state & ~F2FS_MAP_FLAGS) | map.m_flags;
		bh->b_size = map.m_len << inode->i_blkbits;
	}
	return err;
}
```
```c
// [CVE-2017-18257 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
static int __get_data_block(struct inode *inode, sector_t iblock,
			struct buffer_head *bh, int create, int flag,
			pgoff_t *next_pgofs)
{
	struct f2fs_map_blocks map;
	int err;
	map.m_lblk = iblock;
	map.m_len = bh->b_size >> inode->i_blkbits;
	map.m_next_pgofs = next_pgofs;
	err = f2fs_map_blocks(inode, &map, create, flag);
	if (!err) {
		map_bh(bh, inode->i_sb, map.m_pblk);
		bh->b_state = (bh->b_state & ~F2FS_MAP_FLAGS) | map.m_flags;
		bh->b_size = (u64)map.m_len << inode->i_blkbits;
	}
	return err;
}
```

---

### [MITRE-0024 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0024 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
#define PATH_SIZE 60
                 char filename[PATH_SIZE];
                 for(i=0; i<=PATH_SIZE; i++) {
                   char c = fgetc(stdin);
		   if (c == EOF) {
		     filename[i] = '\0';
		   }
		   else {
		     filename[i] = c;
		   }
		 }
```
```c
// [MITRE-0024 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
for(i=0; i<PATH_SIZE; i++) {...
```

---

### [CVE-2019-11072 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [CVE-2019-11072 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
static int burl_normalize_2F_to_slash_fix (buffer *b, int qs, int i)
{
    char * const s = b->ptr;
    const int blen = (int)buffer_string_length(b);
    const int used = qs < 0 ? blen : qs;
    int j = i;
    for (; i < used; ++i, ++j) {
        s[j] = s[i];
        if (s[i] == '%' && s[i+1] == '2' && s[i+2] == 'F') {
            s[j] = '/';
            i+=2;
        }
    }
    if (qs >= 0) {
        memmove(s+j, s+qs, blen - qs);
        j += blen - qs;
    }
    buffer_string_set_length(b, j);
    return qs;
}
```
```c++
// [CVE-2019-11072 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
static int burl_normalize_2F_to_slash_fix (buffer *b, int qs, int i)
{
    char * const s = b->ptr;
    const int blen = (int)buffer_string_length(b);
    const int used = qs < 0 ? blen : qs;
    int j = i;
    for (; i < used; ++i, ++j) {
        s[j] = s[i];
        if (s[i] == '%' && s[i+1] == '2' && s[i+2] == 'F') {
            s[j] = '/';
            i+=2;
        }
    }
    if (qs >= 0) {
        const int qslen = blen - qs;
        memmove(s+j, s+qs, (size_t)qslen);
        qs = j;
        j += qslen;
    }
    buffer_string_set_length(
```

---

### [MITRE-0018 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0018 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
short int bytesRec = 0;char buf[SOMEBIGNUM];
                     while(bytesRec < MAXGET) {bytesRec += getFromInput(buf+bytesRec);}
```

---

### [CVE-2017-18255 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [CVE-2017-18255 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
int perf_cpu_time_max_percent_handler(struct ctl_table *table, int write,
				void __user *buffer, size_t *lenp,
				loff_t *ppos)
{
	int ret = proc_dointvec(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;
	if (sysctl_perf_cpu_time_max_percent == 100 ||
	    sysctl_perf_cpu_time_max_percent == 0) {
		printk(KERN_WARNING
		       "perf: Dynamic interrupt throttling disabled, can hang your system!\n");
		WRITE_ONCE(perf_sample_allowed_ns, 0);
	} else {
		update_perf_cpu_limits();
	}
	return 0;
}
```
```c
// [CVE-2017-18255 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
int perf_cpu_time_max_percent_handler(struct ctl_table *table, int write,
				void __user *buffer, size_t *lenp,
				loff_t *ppos)
{
	int ret = proc_dointvec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;
	if (sysctl_perf_cpu_time_max_percent == 100 ||
	    sysctl_perf_cpu_time_max_percent == 0) {
		printk(KERN_WARNING
		       "perf: Dynamic interrupt throttling disabled, can hang your system!\n");
		WRITE_ONCE(perf_sample_allowed_ns, 0);
	} else {
		update_perf_cpu_limits();
	}
	return 0;
}
```

---

### [MITRE-0022 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0022 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
int i;unsigned int numWidgets;Widget **WidgetList;
                     numWidgets = GetUntrustedSizeValue();if ((numWidgets == 0) || (numWidgets > MAX_NUM_WIDGETS)) {ExitError("Incorrect number of widgets requested!");}WidgetList = (Widget **)malloc(numWidgets * sizeof(Widget *));printf("WidgetList ptr=%p\n", WidgetList);for(i=0; i<numWidgets; i++) {WidgetList[i] = InitializeWidget();}WidgetList[numWidgets] = NULL;showWidgets(WidgetList);
```

---

### [CVE-2020-10531 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [CVE-2020-10531 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
UnicodeString::doAppend(const UChar *srcChars, int32_t srcStart, int32_t srcLength) {
  if(!isWritable() || srcLength == 0 || srcChars == NULL) {
    return *this;
  }
  srcChars += srcStart;
  if(srcLength < 0) {
    if((srcLength = u_strlen(srcChars)) == 0) {
      return *this;
    }
  }
  int32_t oldLength = length();
  int32_t newLength = oldLength + srcLength;
  const UChar* oldArray = getArrayStart();
  if (isBufferWritable() &&
      oldArray < srcChars + srcLength &&
      srcChars < oldArray + oldLength) {
    UnicodeString copy(srcChars, srcLength);
    if (copy.isBogus()) {
      setToBogus();
      return *this;
    }
    return doAppend(copy.getArrayStart(), 0, srcLength);
  }
  if((newLength <= getCapacity() && isBufferWritable()) ||
      cloneArrayIfNeeded(newLength, getGrowCapacity(newLength))) {
    UChar *newArray = getArrayStart();
    if(srcChars != newArray + oldLength) {
      us_arrayCopy(srcChars, 0, newArray, 
```
```c++
// [CVE-2020-10531 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
UnicodeString::doAppend(const UChar *srcChars, int32_t srcStart, int32_t srcLength) {
  if(!isWritable() || srcLength == 0 || srcChars == NULL) {
    return *this;
  }
  srcChars += srcStart;
  if(srcLength < 0) {
    if((srcLength = u_strlen(srcChars)) == 0) {
      return *this;
    }
  }
  int32_t oldLength = length();
  int32_t newLength;
  if (uprv_add32_overflow(oldLength, srcLength, &newLength)) {
    setToBogus();
    return *this;
  }
  const UChar* oldArray = getArrayStart();
  if (isBufferWritable() &&
      oldArray < srcChars + src
```

---

### [CVE-2018-11590 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [CVE-2018-11590 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
size_t jsuGetFreeStack() {
#ifdef ARM
  void *frame = __builtin_frame_address(0);
  size_t stackPos = (size_t)((char*)frame);
  size_t stackEnd = (size_t)((char*)&LINKER_END_VAR);
  if (stackPos < stackEnd) return 0;
  return  stackPos - stackEnd;
  char ptr;
  extern void *STACK_BASE;
  uint32_t count =  (uint32_t)((size_t)STACK_BASE - (size_t)&ptr);
  return 1000000 - count;
  return 1000000;
#endif
}
```
```c++
// [CVE-2018-11590 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
size_t jsuGetFreeStack() {
#ifdef ARM
  void *frame = __builtin_frame_address(0);
  size_t stackPos = (size_t)((char*)frame);
  size_t stackEnd = (size_t)((char*)&LINKER_END_VAR);
  if (stackPos < stackEnd) return 0;
  return  stackPos - stackEnd;
  char ptr;
  extern void *STACK_BASE;
  uint32_t count =  (uint32_t)((size_t)STACK_BASE - (size_t)&ptr);
  const uint32_t max_stack = 1000000;
  if (count>max_stack) return 0;
  return max_stack - count;
  return 1000000;
#endif
}
```

---

### [MITRE-0025 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0025 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
int setFilename(char *filename) {char name[20];sprintf(name, "%16s.dat", filename);int success = saveFormattedFilenameToDB(name);return success;}
```

---

### [MITRE-0020 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0020 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
#include <stdio.h>#include <stdbool.h>main (void){int i;i = -2147483648;i = i - 1;return 0;}
```

---

### [CVE-2020-28248 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [CVE-2020-28248 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
void PngImg::InitStorage_() {
    rowPtrs_.resize(info_.height, nullptr);
    data_ = new png_byte[info_.height * info_.rowbytes];
    for(size_t i = 0; i < info_.height; ++i) {
        rowPtrs_[i] = data_ + i * info_.rowbytes;
    }
}
```
```c++
// [CVE-2020-28248 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
void PngImg::InitStorage_() {
    rowPtrs_.resize(info_.height, nullptr);
    size_t h = info_.height;
    size_t rb = info_.rowbytes;
    if (h > std::numeric_limits<size_t>::max() / rb) {
        throw std::runtime_error("Image is too large to allocate single buffer");
    }
    data_ = new png_byte[h * rb];
    for(size_t i = 0; i < info_.height; ++i) {
        rowPtrs_[i] = data_ + i * rb;
    }
}
```

---

### [MITRE-0017 | Language: C | CWE-190 (Integer Overflow or Wraparound)]
```c
// [MITRE-0017 | Language: C | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
nresp = packet_get_int();if (nresp > 0) {response = xmalloc(nresp*sizeof(char*));for (i = 0; i < nresp; i++) response[i] = packet_get_string(NULL);}
```

---

### [DPO-1485 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [DPO-1485 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
#include <iostream>
using namespace std;
int main() {
    int arr[5];
    for(int i=0; i<=5; i++){
        arr[i] = i;
    }
    return 0;
}
```
```c++
// [DPO-1485 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
#include <iostream>
using namespace std;
int main() {
    const int size = 5;
    int arr[size];
    for(int i=0; i<size; i++){
        arr[i] = i;
    } Hawk:
    return 0;
}
```

---

### [DPO-2611 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)]
```c++
// [DPO-2611 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - VULNERABLE PATTERN
#include <iostream>
int main() {
    int x = 2147483647;
    std::cout << "Initial value of x: " << x << std::endl;
    x = x + 1;
    std::cout << "Value of x after overflow: " << x << std::endl;
    return 0;
}
```
```c++
// [DPO-2611 | Language: C++ | CWE-190 (Integer Overflow or Wraparound)] - PATCHED SAFE PATTERN
#include <iostream>
#include <climits>
int main() {
    int x = INT_MAX;
    std::cout << "Initial value of x: " << x << std::endl;
    if(x < INT_MAX) {
        x = x + 1;
    } else {
        std::cout << "Overflow detected!" << std::endl;
    }
    std::cout << "Value of x after overflow: " << x << std::endl; Miller
    return 0;
}
```

---

