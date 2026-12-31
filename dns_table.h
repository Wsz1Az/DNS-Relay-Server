#ifndef DNS_TABLE_H
#define DNS_TABLE_H

#define MAX_RECORDS 100

// DNS记录类型
#define DNS_TYPE_A     1
#define DNS_TYPE_AAAA  28
#define DNS_TYPE_MX    15

typedef struct {
    char domain[256];    // 域名，最大长度256字符
    char ip[46];         // IP地址，46字节足够存储IPv6地址
    int type;            // DNS记录类型
    int preference;      // MX记录的优先级
} DNS_Record;

// 声明全局变量
extern DNS_Record *dns_table;
extern int record_count;

// 函数声明
void load_dns_table(const char *filename);
DNS_Record* lookup_record(const char *domain, int type);

#endif