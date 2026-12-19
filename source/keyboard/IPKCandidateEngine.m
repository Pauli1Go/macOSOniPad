#import "IPKCandidateEngine.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>

typedef void *MecabraRef;
typedef void *MecabraCandidateRef;
typedef MecabraRef (*fn_MecabraCreateWithOptions)(int, CFURLRef, CFDictionaryRef);
typedef Boolean (*fn_MecabraAnalyzeString)(MecabraRef, CFStringRef, uint64_t, void *);
typedef MecabraCandidateRef (*fn_MecabraGetNextCandidate)(MecabraRef);
typedef CFStringRef (*fn_MecabraCandidateGetSurface)(MecabraCandidateRef);
typedef CFStringRef (*fn_MecabraCandidateGetAnalysisString)(MecabraCandidateRef);
typedef void (*fn_MecabraRelease)(MecabraRef);

static fn_MecabraCreateWithOptions pMecabraCreate;
static fn_MecabraAnalyzeString     pMecabraAnalyze;
static fn_MecabraGetNextCandidate  pMecabraNext;
static fn_MecabraCandidateGetSurface pMecabraSurface;
static fn_MecabraCandidateGetAnalysisString pMecabraAnalysis;
static fn_MecabraRelease           pMecabraRelease;

static void init_mecabra_symbols(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/usr/lib/libmecabra.dylib", RTLD_LAZY);
        if (!h) return;
        pMecabraCreate   = dlsym(h, "MecabraCreateWithOptions");
        pMecabraAnalyze  = dlsym(h, "MecabraAnalyzeString");
        pMecabraNext     = dlsym(h, "MecabraGetNextCandidate");
        pMecabraSurface  = dlsym(h, "MecabraCandidateGetSurface");
        pMecabraAnalysis = dlsym(h, "MecabraCandidateGetAnalysisString");
        pMecabraRelease  = dlsym(h, "MecabraRelease");
    });
}

@implementation IPKCandidate
@end

@interface IPKCandidateEngine ()
@property (nonatomic, assign) MecabraRef mecabraSimp;
@property (nonatomic, assign) MecabraRef mecabraTrad;
@property (nonatomic, strong, nullable) id spellChecker; // AppKit NSSpellChecker (zero Catalyst XPC errors!)
@property (nonatomic, strong) NSMutableString *buffer;
@property (nonatomic, strong) NSMutableString *englishWord;
@property (nonatomic, strong) NSArray<IPKCandidate *> *currentCandidates;
@end

@implementation IPKCandidateEngine

- (instancetype)init {
    self = [super init];
    if (self) {
        init_mecabra_symbols();
        _buffer = [NSMutableString string];
        _englishWord = [NSMutableString string];
        _currentCandidates = @[];
        Class scCls = objc_getClass("NSSpellChecker");
        if (scCls && [scCls respondsToSelector:sel_registerName("sharedSpellChecker")]) {
            _spellChecker = ((id (*)(id, SEL))objc_msgSend)(scCls, sel_registerName("sharedSpellChecker"));
        }
    }
    return self;
}

- (void)dealloc {
    if (_mecabraSimp && pMecabraRelease) pMecabraRelease(_mecabraSimp);
    if (_mecabraTrad && pMecabraRelease) pMecabraRelease(_mecabraTrad);
}

- (MecabraRef)activeMecabra {
    if (!pMecabraCreate) return NULL;
    if (self.mode == IPKCandidateModePinyinSimplified) {
        if (!_mecabraSimp) _mecabraSimp = pMecabraCreate(2, NULL, NULL);
        return _mecabraSimp;
    }
    if (self.mode == IPKCandidateModePinyinTraditional) {
        if (!_mecabraTrad) _mecabraTrad = pMecabraCreate(4, NULL, NULL);
        return _mecabraTrad;
    }
    return NULL;
}

- (NSString *)composingBuffer { return [self.buffer copy]; }
- (BOOL)isComposingPinyin {
    return (self.mode == IPKCandidateModePinyinSimplified || self.mode == IPKCandidateModePinyinTraditional)
        && self.buffer.length > 0;
}
- (NSArray<IPKCandidate *> *)candidates { return self.currentCandidates; }

- (void)setMode:(IPKCandidateMode)mode {
    if (_mode == mode) return;
    _mode = mode;
    [self reset];
}

- (void)reset {
    [self.buffer setString:@""];
    [self.englishWord setString:@""];
    self.currentCandidates = @[];
}

// ---------------------------------------------------------------------------
// Chinese Pinyin via Apple's real libmecabra.dylib
// ---------------------------------------------------------------------------

- (void)refreshPinyinCandidates {
    if (self.buffer.length == 0) {
        self.currentCandidates = @[];
        return;
    }
    MecabraRef m = [self activeMecabra];
    if (!m || !pMecabraAnalyze || !pMecabraNext || !pMecabraSurface) {
        self.currentCandidates = @[];
        return;
    }
    pMecabraAnalyze(m, (__bridge CFStringRef)self.buffer, 0, NULL);
    NSMutableArray<IPKCandidate *> *list = [NSMutableArray arrayWithCapacity:32];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (int i = 0; i < 36; i++) {
        MecabraCandidateRef c = pMecabraNext(m);
        if (!c) break;
        CFStringRef surfRef = pMecabraSurface(c);
        if (!surfRef) continue;
        NSString *surf = [(__bridge NSString *)surfRef copy];
        if (!surf.length || [seen containsObject:surf]) continue;
        [seen addObject:surf];

        NSUInteger consumed = self.buffer.length;
        if (pMecabraAnalysis) {
            CFStringRef analRef = pMecabraAnalysis(c);
            if (analRef) {
                NSString *anal = (__bridge NSString *)analRef;
                // Count letters in analysis string (ignoring apostrophes/separators)
                NSUInteger letters = 0;
                for (NSUInteger k = 0; k < anal.length; k++) {
                    unichar ch = [anal characterAtIndex:k];
                    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) letters++;
                }
                if (letters > 0 && letters <= self.buffer.length) consumed = letters;
            }
        }
        IPKCandidate *item = [IPKCandidate new];
        item.surface = surf;
        item.consumedChars = consumed;
        item.appendSpace = NO;
        [list addObject:item];
    }
    self.currentCandidates = list;
}

static NSString *fullwidthChinesePunctuation(unichar ch) {
    switch (ch) {
        case ',': return @"，";
        case '.': return @"。";
        case '?': return @"？";
        case '!': return @"！";
        case ':': return @"：";
        case ';': return @"；";
        case '(': return @"（";
        case ')': return @"）";
        case '\\': return @"、";
        default: return nil;
    }
}

- (BOOL)handlePinyinCharacter:(NSString *)ch committedOut:(NSString * _Nullable * _Nullable)outCommitted {
    if (outCommitted) *outCommitted = nil;
    if (self.mode != IPKCandidateModePinyinSimplified && self.mode != IPKCandidateModePinyinTraditional) {
        return NO;
    }
    if (ch.length != 1) return NO;
    unichar c = [ch characterAtIndex:0];

    // Lowercase a-z (or apostrophe separator inside composing buffer): append to Pinyin buffer
    if ((c >= 'a' && c <= 'z') || (c == '\'' && self.buffer.length > 0)) {
        if (self.buffer.length < 48) {
            [self.buffer appendString:ch];
            [self refreshPinyinCandidates];
        }
        return YES;
    }

    // While composing Pinyin:
    if (self.buffer.length > 0) {
        // Space commits top candidate!
        if (c == ' ') {
            NSString *committed = [self selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL];
            if (outCommitted) *outCommitted = committed ?: @" ";
            return YES;
        }
        // Digits 1..9 commit candidate 0..8!
        if (c >= '1' && c <= '9') {
            NSUInteger idx = (NSUInteger)(c - '1');
            if (idx < self.currentCandidates.count) {
                NSString *committed = [self selectCandidateAtIndex:idx deleteBeforeInsertOut:NULL];
                if (outCommitted) *outCommitted = committed;
                return YES;
            }
        }
        // Return commits raw ASCII Pinyin!
        if (c == '\n' || c == '\r') {
            NSString *raw = [self commitRawComposingBuffer];
            if (outCommitted) *outCommitted = raw;
            return YES;
        }
        // Punctuation commits top candidate + fullwidth Chinese punctuation!
        NSString *fw = fullwidthChinesePunctuation(c);
        if (fw) {
            NSString *top = [self selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL] ?: @"";
            [self reset];
            if (outCommitted) *outCommitted = [top stringByAppendingString:fw];
            return YES;
        }
        // Any other char: commit top candidate + pass char through
        NSString *top = [self selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL] ?: @"";
        [self reset];
        if (outCommitted) *outCommitted = [top stringByAppendingString:ch];
        return YES;
    }

    // Not currently composing: convert common punctuation to Chinese fullwidth seamlessly!
    NSString *fw = fullwidthChinesePunctuation(c);
    if (fw) {
        if (outCommitted) *outCommitted = fw;
        return YES;
    }
    return NO;
}

- (BOOL)handlePinyinBackspace {
    if (self.buffer.length == 0) return NO;
    [self.buffer deleteCharactersInRange:NSMakeRange(self.buffer.length - 1, 1)];
    [self refreshPinyinCandidates];
    return YES;
}

- (nullable NSString *)commitRawComposingBuffer {
    if (self.buffer.length == 0) return nil;
    NSString *raw = [self.buffer copy];
    [self reset];
    return raw;
}

// ---------------------------------------------------------------------------
// English Predictive Text via native macOS AppKit NSSpellChecker (zero XPC spam!)
// ---------------------------------------------------------------------------

- (void)refreshEnglishPredictions {
    if (self.englishWord.length < 2 || !self.spellChecker) {
        self.currentCandidates = @[];
        return;
    }
    NSRange r = NSMakeRange(0, self.englishWord.length);
    NSArray<NSString *> *comps = ((id (*)(id, SEL, NSRange, id, id, NSInteger))objc_msgSend)(
        self.spellChecker,
        sel_registerName("completionsForPartialWordRange:inString:language:inSpellDocumentWithTag:"),
        r, self.englishWord, @"en", 0);

    NSMutableArray<IPKCandidate *> *list = [NSMutableArray arrayWithCapacity:3];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];

    // If word is misspelled, prepend top spell guess as candidate #1
    NSRange mis = ((NSRange (*)(id, SEL, id, NSInteger, id, BOOL, NSInteger, NSInteger *))objc_msgSend)(
        self.spellChecker,
        sel_registerName("checkSpellingOfString:startingAt:language:wrap:inSpellDocumentWithTag:wordCount:"),
        self.englishWord, 0, @"en", NO, 0, NULL);
    if (mis.location != NSNotFound && comps.count == 0) {
        NSArray<NSString *> *guesses = ((id (*)(id, SEL, NSRange, id, id, NSInteger))objc_msgSend)(
            self.spellChecker,
            sel_registerName("guessesForWordRange:inString:language:inSpellDocumentWithTag:"),
            mis, self.englishWord, @"en", 0);
        for (NSString *g in guesses) {
            if (list.count >= 3) break;
            if (![seen containsObject:g.lowercaseString]) {
                [seen addObject:g.lowercaseString];
                IPKCandidate *it = [IPKCandidate new];
                it.surface = g;
                it.consumedChars = self.englishWord.length;
                it.appendSpace = YES;
                [list addObject:it];
            }
        }
    }

    for (NSString *w in comps) {
        if (list.count >= 3) break;
        if ([seen containsObject:w.lowercaseString]) continue;
        [seen addObject:w.lowercaseString];
        IPKCandidate *it = [IPKCandidate new];
        it.surface = w;
        it.consumedChars = self.englishWord.length;
        it.appendSpace = YES;
        [list addObject:it];
    }
    self.currentCandidates = list;
}

- (void)trackEnglishCharacter:(NSString *)ch {
    if (self.mode != IPKCandidateModeEnglish || !ch.length) return;
    if (ch.length == 1) {
        unichar c = [ch characterAtIndex:0];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '\'') {
            if (self.englishWord.length < 32) {
                [self.englishWord appendString:ch];
                [self refreshEnglishPredictions];
            }
            return;
        }
    }
    // Space / newline / punctuation ends the current English word -> clear prediction bar cleanly!
    [self.englishWord setString:@""];
    self.currentCandidates = @[];
}

- (void)trackEnglishBackspace {
    if (self.mode != IPKCandidateModeEnglish) return;
    if (self.englishWord.length > 0) {
        [self.englishWord deleteCharactersInRange:NSMakeRange(self.englishWord.length - 1, 1)];
        [self refreshEnglishPredictions];
    } else {
        self.currentCandidates = @[];
    }
}

// ---------------------------------------------------------------------------
// Unified Candidate Selection (Chinese Pinyin + English)
// ---------------------------------------------------------------------------

- (nullable NSString *)selectCandidateAtIndex:(NSUInteger)index deleteBeforeInsertOut:(nullable NSUInteger *)outDeleteCount {
    if (outDeleteCount) *outDeleteCount = 0;
    if (index >= self.currentCandidates.count) return nil;
    IPKCandidate *cand = self.currentCandidates[index];
    NSString *out = cand.surface;

    if (self.mode == IPKCandidateModePinyinSimplified || self.mode == IPKCandidateModePinyinTraditional) {
        NSUInteger toRemove = MIN(cand.consumedChars, self.buffer.length);
        // Also eat any leading apostrophe separator after removed prefix
        if (toRemove > 0) {
            [self.buffer deleteCharactersInRange:NSMakeRange(0, toRemove)];
        }
        while (self.buffer.length > 0 && [self.buffer characterAtIndex:0] == '\'') {
            [self.buffer deleteCharactersInRange:NSMakeRange(0, 1)];
        }
        [self refreshPinyinCandidates];
        return out;
    }

    if (self.mode == IPKCandidateModeEnglish) {
        if (outDeleteCount) *outDeleteCount = cand.consumedChars;
        NSString *res = cand.appendSpace ? [out stringByAppendingString:@" "] : out;
        [self.englishWord setString:@""];
        self.currentCandidates = @[];
        return res;
    }
    return out;
}

@end
