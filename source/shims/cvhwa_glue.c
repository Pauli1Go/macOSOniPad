#include <stddef.h>
#include <stdint.h>
void* CVHWAFeatureExtractionConfigCreate(void) { return 0; }
void CVHWAFeatureExtractionConfigRelease(void* p) { (void)p; }
int CVHWAFeatureExtractionConfigSetEnableOrientationAssignment(void* a, int b) { (void)a;(void)b; return 0; }
int CVHWAFeatureExtractionConfigSetEnableParedGrid(void* a, int b) { (void)a;(void)b; return 0; }
int CVHWAFeatureExtractionConfigSetImageSize(void* a, int b, int c) { (void)a;(void)b;(void)c; return 0; }
int CVHWAFeatureExtractionConfigSetMaxImageSize(void* a, int b, int c) { (void)a;(void)b;(void)c; return 0; }
int CVHWAFeatureExtractionConfigSetMaxNumberOfKeypoints(void* a, int b) { (void)a;(void)b; return 0; }
int CVHWAFeatureExtractionConfigSetNumberOfOctaves(void* a, int b) { (void)a;(void)b; return 0; }
int CVHWAFeatureExtractionConfigSetResponseThreshold(void* a, float b) { (void)a;(void)b; return 0; }
void* CVHWAFeatureExtractionCreate(void* a) { (void)a; return 0; }
void* CVHWAFeatureExtractionGetActionBuffer(void* a) { (void)a; return 0; }
size_t CVHWAFeatureExtractionGetActionSizeInBytes(void* a) { (void)a; return 0; }
void* CVHWAFeatureExtractionGetOperationBuffer(void* a) { (void)a; return 0; }
size_t CVHWAFeatureExtractionGetOperationSizeInBytes(void* a) { (void)a; return 0; }
size_t CVHWAFeatureExtractionGetOutputReserveSizeInBytes(void* a) { (void)a; return 0; }
size_t CVHWAFeatureExtractionGetOutputSizeInBytes(void* a) { (void)a; return 0; }
int CVHWAFeatureExtractionInitDirect(void* a) { (void)a; return -1; }
int CVHWAFeatureExtractionProcessHwOutputs(void* a) { (void)a; return -1; }
void CVHWAFeatureExtractionRelease(void* a) { (void)a; }
